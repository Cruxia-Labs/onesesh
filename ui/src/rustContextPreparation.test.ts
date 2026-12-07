// Source-prepared. Root exclusively runs these tests and all actual-service qualification.
import test from "node:test";
import assert from "node:assert/strict";
import {preparedContext, sha} from "../tests/rustContextPreparation.fixture.mjs";
import {ConversationJournal, CONVERSATION_PENDING_KEY, conversationCanonical, conversationCommandSession,
  parseConversationReceipt, parsePendingConversation, prepareContextCommand, prepareInvestigationCommand,
  type ConversationInfo, type ConversationInvestigation, type ConversationMessage, type ConversationSession,
  type ConversationReceipt, type PreparationRoute} from "./rustConversation.ts";
import {RustConversationClient, type ConversationFetch, type ConversationLock} from "./rustConversationApi.ts";

const signal = () => new AbortController().signal, lock: ConversationLock = async action => action();
const base: ConversationInfo = {generation: "preparation-fixture", schema_version: 22, sequence: 24, head: "a".repeat(64)};
const session: ConversationSession = {id: "owner", version: 23};
const investigation: ConversationInvestigation = {id: "existing", session: "owner", version: 1, mode: "exploration", question: "What changed?"};
const messages: ConversationMessage[] = Array.from({length: 22}, (_, index) => ({id: `message-${index + 1}`, session: "owner", version: 1,
  insertionVersion: index + 2, content: index === 0 ? "<script>not executable</script> λ\nOriginal first message" : `Message ${index + 1} 🧪`}));
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), {status, headers: {"Content-Type": "application/json"}});
function fixture() {
  const values = new Map<string, string>(), storage = {getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => {values.set(key, value);}, removeItem: (key: string) => {values.delete(key);}};
  const journal = new ConversationJournal(storage), calls: Array<{path: string; method: string}> = [];
  let info = {...base}, version = session.version, lost = false, receiptMissing = false;
  const entities = new Map<string, any>(), contexts = new Map<string, any>(), receipts = new Map<string, ConversationReceipt>();
  const investigationEntity = (value: ConversationInvestigation) => ({key: `investigation:${value.id}`, kind: "investigation", version: value.version,
    data: {investigation_id: value.id, session_id: value.session, question: value.question, mode: value.mode, accepted_plan_sha256: null}});
  entities.set("investigation:existing", investigationEntity(investigation));
  entities.set("investigation:foreign", investigationEntity({...investigation, id: "foreign", session: "other"}));
  messages.forEach(message => entities.set(`message:${message.id}`, {key: `message:${message.id}`, kind: "message", version: 1,
    data: {session_id: message.session, message_id: message.id, content: message.content, insertion_session_version: message.insertionVersion}}));
  const transport: ConversationFetch = async (path, init) => {
    calls.push({path, method: String(init.method)});
    if (path === "/v2/info") return json(info);
    if (init.method === "POST") {
      const pending = await journal.read(); assert.ok(pending); assert.equal(init.body, pending.requestJson);
      const command = pending.command;
      assert.equal(command.expected_head, info.head); assert.equal(pending.requestHash, sha(conversationCanonical(command)));
      assert.equal(command.preconditions["session:owner"], version);
      let outcome: ConversationReceipt["outcome"];
      if (command.type === "investigation.create") {
        assert.equal(path, "/v2/commands");
        const value = investigationEntity({id: command.payload.investigation_id, session: command.payload.session_id,
          question: command.payload.question, version: 1, mode: "exploration"});
        entities.set(value.key, value); outcome = {entity_key: value.key, version: 1};
      } else {
        assert.equal(command.type, "context.retain"); assert.equal(path, "/v2/context/commands");
        const chosen = command.payload.message_ids.map(id => messages.find(message => message.id === id)!);
        const value = preparedContext(command.payload, {...session, version}, chosen);
        contexts.set(command.payload.context_id, value); entities.set(value.context.key, value.context);
        outcome = {entity_key: value.context.key, version: 1, request_sha256: value.context.data.request_sha256,
          manifest_sha256: value.context.data.manifest_sha256, status: "retained_unsent", dispatch_authorized: false, delivery: "not_attempted"};
      }
      info = {...info, sequence: info.sequence + 1, head: sha(info.head + command.command_id)};
      const receipt = {command_id: command.command_id, request_hash: pending.requestHash, sequence: info.sequence, head: info.head, outcome};
      receipts.set(command.command_id, receipt);
      if (lost) throw new TypeError("synthetic lost response after commit");
      return json(receipt);
    }
    if (path.startsWith("/v2/entities/")) {
      const key = decodeURIComponent(path.slice("/v2/entities/".length));
      if (key === "session:owner") return json({key, kind: "session", version, data: {session_id: "owner"}});
      const value = entities.get(key); return value ? json(value) : json({error: "not_found"}, 404);
    }
    const detail = /^\/v2\/sessions\/owner\/investigations\/existing\/contexts\/([A-Za-z0-9_-]+)\?generation=preparation-fixture$/.exec(path);
    if (detail) {
      const value = contexts.get(detail[1]); return value ? json(value) : json({error: "not_found"}, 404);
    }
    if (path.startsWith("/v2/receipts/")) {
      const value = receipts.get(path.slice("/v2/receipts/".length)); return value && !receiptMissing ? json(value) : json({error: "not_found"}, 404);
    }
    throw new Error(`Unexpected fixture route ${path}`);
  };
  return {journal, storage, calls, contexts, entities, transport, client: new RustConversationClient("fixture-only", transport),
    setLost: (value: boolean) => {lost = value;}, setReceiptMissing: (value: boolean) => {receiptMissing = value;},
    appendLater: () => {version += 1; info = {...info, sequence: info.sequence + 1, head: sha(info.head + "later")};},
    setGeneration: (value: string) => {info = {...info, generation: value};}};
}
const selected = [messages[0], messages[20]]; // Across the 20-message page boundary; intermediate messages omitted.
const retain = (f: ReturnType<typeof fixture>, route: PreparationRoute = "anthropic_direct") =>
  f.client.retainContext(f.journal, base, session, investigation, selected, "saved-context", route, 1048576, 4096, signal(), lock);

test("investigation and context commands retain exact explicit scopes and preconditions", async () => {
  const a = await prepareInvestigationCommand(base, session, "new-investigation", "Question λ", "create-investigation");
  assert.equal(a.command.type, "investigation.create"); assert.equal(a.command.preconditions["session:owner"], 23);
  assert.equal(a.command.preconditions["investigation:new-investigation"], 0);
  assert.deepEqual(await parsePendingConversation(JSON.stringify(a)), a);
  const b = await prepareContextCommand(base, session, investigation, selected, "context-one", "anthropic_direct", 1048576, 4096, "retain-context");
  assert.equal(conversationCommandSession(b.command), "owner");
  assert.deepEqual(b.command.preconditions, {"session:owner": 23, "investigation:existing": 1, "research_context:context-one": 0,
    "message:message-1": 1, "message:message-21": 1});
  assert.deepEqual(await parsePendingConversation(JSON.stringify(b)), b);
  const changed = structuredClone(b); changed.command.preconditions["session:other"] = 23;
  await assert.rejects(parsePendingConversation(JSON.stringify(changed)));
});

test("investigation commit joins exact command, question, entity and session without updating session", async () => {
  const f = fixture();
  const result = await f.client.createInvestigation(f.journal, base, session, "new-investigation", "Question λ", signal(), lock);
  assert.equal(result.kind, "committed"); assert.equal(await f.journal.read(), null);
  const value = await f.client.readInvestigation(base, session, "new-investigation", signal());
  assert.deepEqual(value, {id: "new-investigation", session: "owner", question: "Question λ", version: 1, mode: "exploration"});
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

for (const route of ["anthropic_direct", "openrouter_inferencenet"] as const) test(`${route}: exact selected originals, order, omissions, receipt digests and immutable cutoff`, async () => {
  const f = fixture(), result = await retain(f, route);
  assert.equal(result.kind, "committed"); assert.ok(result.kind === "committed" && result.context);
  if (result.kind !== "committed" || !result.context) throw new Error("context absent");
  assert.equal(result.receipt.outcome.request_sha256, result.context.requestSha);
  assert.equal(result.receipt.outcome.manifest_sha256, result.context.manifestSha);
  assert.deepEqual(result.context.sources.map(source => source.content), selected.map(message => message.content));
  assert.deepEqual(result.context.sources.map(source => source.id), selected.map(message => `message:${message.id}`));
  assert.equal(result.context.requestText.includes(messages[1].content), false);
  const saved = result.context.requestText, boundary = f.calls.length;
  f.appendLater();
  const reopened = await f.client.readContext(base, {...session, version: 24}, investigation, "saved-context", signal());
  assert.equal(reopened.requestText, saved); assert.equal(reopened.cutoff, 23);
  assert.ok(f.calls.slice(boundary).every(call => call.method === "GET"));
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

test("lost retention response survives reload and missing receipt; recovery remains GET-only", async () => {
  const f = fixture(); f.setLost(true); assert.equal((await retain(f)).kind, "unresolved");
  const exact = f.storage.getItem(CONVERSATION_PENDING_KEY); assert.ok(exact);
  const reloaded = new RustConversationClient("new-memory-token", f.transport), journal = new ConversationJournal(f.storage);
  const boundary = f.calls.length; f.setReceiptMissing(true);
  const missing = await reloaded.resolve(journal, base, signal(), lock);
  assert.equal(missing.kind, "unresolved"); assert.ok(missing.kind === "unresolved" && missing.notFound);
  assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), exact);
  f.setReceiptMissing(false); const resolved = await reloaded.resolve(journal, base, signal(), lock);
  assert.equal(resolved.kind, "committed"); assert.equal(await journal.read(), null);
  assert.ok(f.calls.slice(boundary).every(call => call.method === "GET"));
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

test("foreign session, stale versions, altered originals, over-16 selection and too-small budget refuse before POST", async () => {
  const cases = [
    async (f: ReturnType<typeof fixture>) => { f.appendLater(); return retain(f); },
    async (f: ReturnType<typeof fixture>) => { f.entities.get("investigation:existing").version = 2; return retain(f); },
    async (f: ReturnType<typeof fixture>) => f.client.retainContext(f.journal, base, session, {...investigation, session: "other"}, selected, "id", "anthropic_direct", 1048576, 4096, signal(), lock),
    async (f: ReturnType<typeof fixture>) => f.client.retainContext(f.journal, base, session, investigation, [{...messages[0], session: "other"}], "id", "anthropic_direct", 1048576, 4096, signal(), lock),
    async (f: ReturnType<typeof fixture>) => f.client.retainContext(f.journal, base, session, investigation, messages.slice(0, 17), "id", "anthropic_direct", 1048576, 4096, signal(), lock),
    async (f: ReturnType<typeof fixture>) => f.client.retainContext(f.journal, base, session, investigation, selected, "id", "anthropic_direct", 1, 4096, signal(), lock),
    async (f: ReturnType<typeof fixture>) => { f.entities.get("message:message-1").data.content = "changed"; return retain(f); },
  ];
  for (const operation of cases) {
    const f = fixture(); await assert.rejects(operation(f));
    assert.equal(await f.journal.read(), null); assert.ok(f.calls.every(call => call.method === "GET"));
  }
  const f = fixture(); await assert.rejects(f.client.readInvestigation(base, session, "foreign", signal()));
});

test("receipt or retained-context disagreement never clears a pending context", async () => {
  const f = fixture(); f.setLost(true); await retain(f);
  const pending = await f.journal.read(); assert.ok(pending);
  const raw = f.contexts.get("saved-context"), data = raw.context.data;
  const receipt = {command_id: pending.command.command_id, request_hash: pending.requestHash, sequence: 25, head: "b".repeat(64),
    outcome: {entity_key: "research_context:saved-context", version: 1, request_sha256: data.request_sha256, manifest_sha256: data.manifest_sha256,
      status: "retained_unsent", delivery: "not_attempted", dispatch_authorized: false}};
  for (const changed of [{...receipt, request_hash: "f".repeat(64)}, {...receipt, sequence: 26},
    {...receipt, outcome: {...receipt.outcome, entity_key: "research_context:foreign"}},
    {...receipt, outcome: {...receipt.outcome, dispatch_authorized: true}}]) assert.throws(() => parseConversationReceipt(changed, pending));
  const exact = f.storage.getItem(CONVERSATION_PENDING_KEY);
  raw.request_json += " ";
  const result = await f.client.resolve(f.journal, base, signal(), lock);
  assert.equal(result.kind, "unresolved"); assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), exact);
  f.setGeneration("replacement"); await assert.rejects(f.client.resolve(f.journal, base, signal(), lock));
  assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), exact); assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

test("a frozen insertion-version disagreement preserves pending even when IDs and source text match", async () => {
  const f = fixture(); f.setLost(true); await retain(f);
  const exact = f.storage.getItem(CONVERSATION_PENDING_KEY), boundary = f.calls.length;
  assert.ok(exact);
  // Keep the valid request/manifest/receipt hashes and exact original body; alter only the independent source record position.
  f.entities.get("message:message-1").data.insertion_session_version = 3;
  const result = await f.client.resolve(f.journal, base, signal(), lock);
  assert.equal(result.kind, "unresolved");
  assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), exact);
  assert.ok(f.calls.slice(boundary).every(call => call.method === "GET"));
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

test("context page binds its cursor, scope and revision and redacts withdrawn slots", async () => {
  const rows = Array.from({length: 10}, (_, i) => ({accessible: true, sequence: 24-i, context_id: "context-"+i,
    route: "anthropic_direct", request_bytes: 128, manifest_bytes: 256}));
  const first = {schema: "episode-contexts/1", read_only: true, generation: base.generation,
    session_id: session.id, investigation_id: investigation.id, head: base.head, items: rows, next_before_sequence: 15};
  const last = {...first, items: [{accessible: false, sequence: 9}], next_before_sequence: null};
  const paths: string[] = [];
  const api = new RustConversationClient("fixture-only", async (url, init) => {
    assert.equal(init.method,"GET"); paths.push(url); return json(paths.length === 1 ? first : last);
  });
  const page = await api.listContexts(base, session, investigation, signal());
  assert.deepEqual((await api.listContexts(base, session, investigation, signal(), page)).items, last.items);
  assert.deepEqual(paths, ["/v2/sessions/owner/investigations/existing/contexts?generation=preparation-fixture&limit=10",
    "/v2/sessions/owner/investigations/existing/contexts?generation=preparation-fixture&limit=10&before_sequence=15&expected_head="+base.head]);
  await assert.rejects(api.listContexts(base,session,{...investigation,id:"sibling"},signal(),page));
  assert.equal(paths.length,2);
  for (const value of [{...last, head:"f".repeat(64)}, {...last, generation:"another"}, {...last, session_id:"sibling"},
      {...last, investigation_id:"sibling"}, {...last,items:[{...last.items[0],context_id:"revoked"}]},
      {...last,items:[{...last.items[0],sequence:15}]}, {...last,next_before_sequence:9},
      {...last,items:[{...rows[9], sequence:9, request_bytes:-1}]}]) {
    const bad = new RustConversationClient("fixture-only", async () => json(value));
    await assert.rejects(bad.listContexts(base,session,investigation,signal(),page));
  }
});

test("manual detail refuses a correctly hashed original from a sibling investigation", async () => {
  const id = "known";
  const original = preparedContext({context_id:id,investigation_id:"sibling",route:"anthropic_direct",message_ids:[messages[0].id],
    include_scientific_head:false,inventory_grant_ids:[],ordered_ids:[],pinned_ids:[],excluded_ids:[],max_source_bytes:1024,max_output_tokens:64},
    session,[messages[0]]);
  const api = new RustConversationClient("fixture-only", async (url, init) => {
    assert.equal(init.method,"GET");
    if (url === "/v2/info") return json(base);
    assert.equal(url,"/v2/sessions/owner/investigations/existing/contexts/known?generation=preparation-fixture");
    return json(original);
  });
  await assert.rejects(api.readContext(base,session,investigation,id,signal()), /another session or investigation/);
});
