import {PROGRESS_LIMITATIONS} from "./episodeProgress.ts";
import assert from "node:assert/strict";
import test from "node:test";
import {episodeWorkbench} from "./episodeWorkbench.ts";
import {ConversationJournal, conversationBytes, conversationSha, parseConversationReceipt, parsePendingConversation,
  prepareEpisodeFollowup, type ConversationInfo, type ConversationCommand} from "./rustConversation.ts";
import {RustConversationClient, type ConversationFetch} from "./rustConversationApi.ts";

const info: ConversationInfo = {generation: "fixture-generation", schema_version: 15, sequence: 21, head: "a".repeat(64)};
const session = {id: "session", version: 3};
const signal = () => new AbortController().signal;
const lock = async <T>(operation: () => Promise<T>) => operation();
function rawEpisode() {
  return {schema: "episode-return/1", generation: info.generation, head: info.head, read_only: true,
    episode: {session_id: session.id, session_version: session.version, investigation: {key: "investigation:inv", kind: "investigation", version: 2,
      data: {investigation_id: "inv", session_id: session.id, question: "Will the observation reproduce?", mode: "planning", accepted_plan_sha256: null}},
    action_version: 4, authored_next_action: {status: "pending", record: {session_id: session.id, investigation_id: "inv", investigation_version: 2,
      author_command_id: "author", kind: "record_followup_question", instruction: "Record a question about replication.", source_record_id: null as string | null,
      completed_followup_id: null as string | null}}, forecast: {status: "not_recorded"}}, source_record: null as unknown};
}
const parse = (raw: unknown) => episodeWorkbench(raw, info.generation, session.id, "inv");
async function sourceEpisode() {
  const raw = rawEpisode(), documentJson = JSON.stringify({schema_version: 1, kind: "observation", statement: "Three marks in four trials.", sources: [], dependencies: [], revises: null});
  raw.episode.authored_next_action.record.source_record_id = "observation";
  raw.source_record = {record: {key: "scientific_record:observation", kind: "scientific_record", version: 1,
    data: {record_id: "observation", investigation_id: "inv", kind: "observation", document: {sha256: await conversationSha(documentJson), size_bytes: conversationBytes(documentJson)}}},
    review_state: {key: "scientific_review_state:observation", kind: "scientific_review_state", version: 2, data: {record_id: "observation", open_review_ids: ["review1"]}},
    document_json: documentJson};
  return raw;
}
test("scoped episode projects authored state and digest-checked source without inventing obligations or completion", async () => {
  const episode = await parse(await sourceEpisode());
  assert.equal(episode.action.status, "pending"); assert.equal(episode.source?.statement, "Three marks in four trials.");
  assert.deepEqual(episode.source?.openReviewIds, ["review1"]); assert.equal(episode.forecast.status, "not_recorded");
  assert.equal("obligations" in episode, false); assert.equal("complete" in episode, false);
  for (const status of ["not_recorded", "source_unavailable"]) {
    const raw = rawEpisode();
    const value = await parse({...raw, episode: {...raw.episode, action_version: status === "not_recorded" ? 0 : 4, authored_next_action: {status}}});
    assert.deepEqual(value.action, {status}); assert.equal(value.source, null);
  }
});
test("foreign scopes, inconsistent action states, stale evidence and altered document bytes refuse", async () => {
  const raw = rawEpisode();
  for (const [generation, owner, investigation] of [["other", session.id, "inv"], [info.generation, "other", "inv"], [info.generation, session.id, "other"]])
    await assert.rejects(() => episodeWorkbench(raw, generation, owner, investigation));
  for (const change of [{status: "completed"}, {status: "requires_reauthoring"}, {record: {...raw.episode.authored_next_action.record, investigation_version: 1}}])
    await assert.rejects(() => parse({...raw, episode: {...raw.episode, authored_next_action: {...raw.episode.authored_next_action, ...change}}}));
  const sourced = await sourceEpisode();
  await assert.rejects(() => parse({...sourced, episode: {...sourced.episode, authored_next_action: {status: "source_unavailable"}}}));
  await assert.rejects(() => parse({...sourced, source_record: {...sourced.source_record as object, document_json: "{}"}}));
  const stale = rawEpisode(); stale.episode.authored_next_action.record.investigation_version = 1;
  stale.episode.authored_next_action.status = "requires_reauthoring";
  assert.equal((await parse(stale)).action.status, "requires_reauthoring");
  const done = rawEpisode(); done.episode.authored_next_action.status = "completed"; done.episode.authored_next_action.record.completed_followup_id = "followup";
  assert.equal((await parse(done)).action.status, "completed");
});
test("follow-up envelope preserves strict head, three scoped preconditions, exact question and author binding", async () => {
  const episode = await parse(rawEpisode()), question = "Exact question?\nλ";
  const pending = await prepareEpisodeFollowup(info, episode, question, {command: "command", followup: "followup"});
  assert.deepEqual(pending.command.preconditions, {"session:session": 3, "investigation:inv": 2, "episode_action:inv": 4});
  assert.equal(pending.command.type, "episode.record_followup_question"); assert.equal(pending.command.expected_head, episode.head);
  assert.equal(pending.command.payload.question, question); assert.deepEqual(await parsePendingConversation(JSON.stringify(pending)), pending);
  await assert.rejects(() => prepareEpisodeFollowup({...info, head: "b".repeat(64)}, episode, question));
  await assert.rejects(() => parsePendingConversation(JSON.stringify({...pending, episodeBinding: undefined})));
  const receipt = {command_id: "command", request_hash: pending.requestHash, sequence: 22, head: "b".repeat(64),
    outcome: {entity_key: "episode_followup:followup", version: 1, investigation_id: "inv", author_command_id: "author"}};
  assert.deepEqual(parseConversationReceipt(receipt, pending), receipt);
  assert.throws(() => parseConversationReceipt({...receipt, outcome: {...receipt.outcome, author_command_id: "other"}}, pending));
});

async function fixture(withSource = false) {
  const raw = withSource ? await sourceEpisode() : rawEpisode();
  const values = new Map<string, string>(), storage = {getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => {values.set(key, value);}, removeItem: (key: string) => {values.delete(key);}};
  const journal = new ConversationJournal(storage), calls: {path: string; method: string}[] = [];
  let current = {...info}, receipt: unknown = null, command: ConversationCommand | null = null;
  let mode = "normal";
  const transport: ConversationFetch = async (path, init) => {
    calls.push({path, method: String(init.method)});
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer fixture-only");
    assert.equal(init.credentials, "omit"); assert.equal(init.cache, "no-store"); assert.equal(init.redirect, "error");
    if (path === "/v2/info") return Response.json(current);
    if (path.endsWith("/return")) return Response.json(raw);
    if (path === "/v2/commands") {
      const pending = await journal.read(); assert.ok(pending); assert.equal(init.body, pending.requestJson);
      command = pending.command;
      assert.equal(command.type, "episode.record_followup_question");
      if (mode === "reject") return Response.json({error: "conflict"}, {status: 409});
      receipt = {command_id: command.command_id, request_hash: pending.requestHash, sequence: 22, head: "b".repeat(64),
        outcome: {entity_key: `episode_followup:${command.payload.followup_id}`, version: 1, investigation_id: "inv", author_command_id: mode === "wrong-author" ? "other" : "author"}};
      current = {...info, sequence: 22, head: "b".repeat(64)};
      if (mode === "lost") throw new TypeError("lost after commit");
      return Response.json(receipt);
    }
    if (path.startsWith("/v2/receipts/")) return mode === "missing" ? Response.json({error: "not_found"}, {status: 404}) : Response.json(receipt);
    if (path === "/v2/entities/session%3Asession") return Response.json({key: "session:session", kind: "session", version: 3, data: {session_id: "session"}});
    if (path.includes("/followups/")) {
      if (mode === "revoked" || mode === "wrong-author") return Response.json({error: "conflict"}, {status: 409});
      if (mode === "gone") return Response.json({error: "not_found"}, {status: 404});
      if (mode === "untyped-conflict") return Response.json({message: "proxy conflict"}, {status: 409});
      if (mode === "transport") throw new TypeError("read failed");
      if (mode === "malformed") return Response.json({});
      assert.ok(command?.type === "episode.record_followup_question");
      return Response.json({key: `episode_followup:${command.payload.followup_id}`, kind: "episode_followup", version: 1,
        data: {...command.payload, question: mode === "altered" ? "different" : command.payload.question,
          author_command_id: "author", source_record_id: raw.episode.authored_next_action.record.source_record_id, investigation_version: 2}});
    }
    throw new Error(`Unexpected route ${path}`);
  };
  return {journal, storage, values, calls, transport, client: new RustConversationClient("fixture-only", transport), episode: await parse(raw),
    setMode: (next: string) => {mode = next;}, setInfo: (next: ConversationInfo) => {current = next;}};
}
test("episode read uses one scoped GET; follow-up stores before its sole POST then verifies scoped record", async () => {
  const f = await fixture();
  await f.client.readEpisode(info, session, "inv", signal());
  assert.deepEqual(f.calls, [{path: "/v2/sessions/session/investigations/inv/return", method: "GET"}]);
  const result = await f.client.recordEpisodeFollowup(f.journal, info, f.episode, "Will a new sample reproduce this?", signal(), lock);
  assert.equal(result.kind, "committed"); assert.equal(await f.journal.read(), null);
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
  assert.ok(f.calls.some(call => call.path.includes("/followups/")));
  assert.equal(f.calls.some(call => call.path.startsWith("/api/") || call.path.includes("episode_followup%3A")), false);
  assert.equal([...f.values.values()].some(value => value.includes("fixture-only")), false);
});
test("an explicit execution open uses two authenticated reads and preserves unavailable or changed-head targets", async () => {
  const paths: string[] = [];
  let mode = "valid";
  const client = new RustConversationClient("fixture-only", async (path, init) => {
    paths.push(path);
    assert.equal(init.method, "GET"); assert.equal(init.body, undefined); assert.equal(init.cache, "no-store");
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer fixture-only");
    if (path.endsWith("/return")) return Response.json(rawEpisode());
    assert.equal(path, "/v2/sessions/session/investigations/inv/progress/executions/chosen");
    if (mode === "old") return Response.json({}, {status: 404});
    if (mode === "denied") return Response.json({}, {status: 403});
    return Response.json({schema: "episode-execution-progress/1", read_only: true, generation: info.generation,
      head: mode === "changed" ? "b".repeat(64) : info.head, session_id: session.id, investigation_id: "inv",
      limitations: PROGRESS_LIMITATIONS, execution: {execution_id: "chosen", investigation_id: "inv", version: 2, resource_class: "cpu",
        status: "uncertain", needs_reconciliation: true, hard_conflict: false, reservation_nano_usd: "10", effective_hold_nano_usd: "10",
        settled_spend_nano_usd: "0", has_open_obligation: true, recipient: {kind: "unbound", human_delivery: "not_projected"},
        attempts: [{attempt_id: "attempt", status: "start_consumed", settled: false, known_cost_nano_usd: null, collection: null}]}});
  });
  const open = () => client.readEpisode(info, session, "inv", signal(), "chosen");
  const snapshot = await open();
  assert.ok(snapshot.selectedExecution?.status === "available");
  assert.equal(snapshot.selectedExecution.value.id, "chosen"); assert.equal(snapshot.selectedExecution.value.effectiveHold, "10");
  assert.equal(snapshot.progress.status, "unavailable");
  assert.deepEqual(paths, ["/v2/sessions/session/investigations/inv/return", "/v2/sessions/session/investigations/inv/progress/executions/chosen"]);
  mode = "old"; assert.deepEqual((await open()).selectedExecution, {id: "chosen", status: "unavailable", reason: "missing"});
  mode = "changed"; assert.deepEqual((await open()).selectedExecution, {id: "chosen", status: "unavailable", reason: "unmatched"});
  mode = "denied"; await assert.rejects(open, /denied/);
  const before = paths.length;
  await assert.rejects(() => client.readEpisode(info, session, "inv", signal(), "bad/id"));
  assert.equal(paths.length, before);
});
test("lost follow-up response survives reload; missing receipt never resends or clears it", async () => {
  const f = await fixture(); f.setMode("lost");
  assert.equal((await f.client.recordEpisodeFollowup(f.journal, info, f.episode, "Retain exactly once?", signal(), lock)).kind, "unresolved");
  const pending = await f.journal.read(); f.calls.length = 0; f.setMode("missing");
  const client = new RustConversationClient("fixture-only", f.transport), journal = new ConversationJournal(f.storage);
  assert.equal((await client.resolve(journal, info, signal(), lock)).kind, "unresolved");
  assert.deepEqual(await journal.read(), pending); assert.ok(f.calls.every(call => call.method === "GET"));
  f.setMode("normal"); assert.equal((await client.resolve(journal, info, signal(), lock)).kind, "committed");
  assert.equal(await journal.read(), null); assert.ok(f.calls.every(call => call.method === "GET"));
});
test("matching receipt with typed source denial resolves commit without disclosing current content or resending", async () => {
  for (const recover of [false, true]) {
    const f = await fixture(true); f.setMode(recover ? "lost" : "revoked");
    let result = await f.client.recordEpisodeFollowup(f.journal, info, f.episode, "Question whose source was later revoked?", signal(), lock);
    if (recover) {
      assert.equal(result.kind, "unresolved"); f.calls.length = 0; f.setMode("revoked");
      result = await new RustConversationClient("fixture-only", f.transport).resolve(new ConversationJournal(f.storage), info, signal(), lock);
      assert.ok(f.calls.every(call => call.method === "GET"));
    }
    assert.equal(result.kind, "committed"); assert.ok(result.kind === "committed" && result.followupContent === "unavailable");
    assert.equal(await f.journal.read(), null);
    assert.ok([...f.values.values()].some(value => value.includes('"resolution"')));
  }
});
test("uncited conflict, absent note, transport, malformed or mismatched note remain unresolved despite receipt", async () => {
  for (const mode of ["revoked", "gone", "untyped-conflict", "transport", "malformed", "altered"]) {
    const f = await fixture(mode !== "revoked"); f.setMode(mode);
    assert.equal((await f.client.recordEpisodeFollowup(f.journal, info, f.episode, "Verify the original question?", signal(), lock)).kind, "unresolved");
    const pending = await f.journal.read(); assert.ok(pending); f.calls.length = 0;
    assert.equal((await f.client.resolve(f.journal, info, signal(), lock)).kind, "unresolved");
    assert.deepEqual(await f.journal.read(), pending); assert.ok(f.calls.every(call => call.method === "GET"));
  }
});
test("mismatched receipt cannot become confirmed through a cited source denial", async () => {
  const f = await fixture(true); f.setMode("wrong-author");
  assert.equal((await f.client.recordEpisodeFollowup(f.journal, info, f.episode, "Wrong receipt?", signal(), lock)).kind, "unresolved");
  assert.ok(await f.journal.read()); assert.ok(f.calls.every(call => !call.path.includes("/followups/")));
  f.calls.length = 0;
  assert.equal((await f.client.resolve(f.journal, info, signal(), lock)).kind, "unresolved");
  assert.ok(await f.journal.read()); assert.ok(f.calls.every(call => call.method === "GET" && !call.path.includes("/followups/")));
});
test("changed head and nonpending actions prevent staging or POST; definite conflicts require acknowledgement", async () => {
  const f = await fixture(); f.setInfo({...info, head: "c".repeat(64)});
  await assert.rejects(() => f.client.recordEpisodeFollowup(f.journal, info, f.episode, "Stale?", signal(), lock));
  assert.equal(await f.journal.read(), null); assert.ok(f.calls.every(call => call.method === "GET"));
  for (const status of ["completed", "requires_reauthoring", "source_unavailable", "not_recorded"])
    await assert.rejects(() => prepareEpisodeFollowup(info, {...f.episode, action: {status} as never}, "Blocked?"));
  const g = await fixture(); g.setMode("reject");
  assert.equal((await g.client.recordEpisodeFollowup(g.journal, info, g.episode, "Conflict?", signal(), lock)).kind, "rejected");
  assert.ok((await g.journal.read())?.rejection); g.calls.length = 0;
  assert.equal((await g.client.resolve(g.journal, info, signal(), lock)).kind, "rejected");
  assert.ok(g.calls.every(call => call.method === "GET"));
});
