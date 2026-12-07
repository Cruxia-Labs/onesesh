import assert from "node:assert/strict";
import test from "node:test";
import { textDigest, visibleRepliesProjection, validateCompleteReply, type VisibleReply } from "./visibleReplies.ts";
import { getVisibleReply, ReadCoordinator } from "./api.ts";
import type { HumanSnapshot } from "./onesesh.ts";

const head = "a".repeat(64), newer = "b".repeat(64);
const branches = [{branch_id: "branch", label: "Synthetic branch"}];
const session: HumanSnapshot = {schema_version: 1, read_only: true, session_id: "owner", head, version: 3, focus_branch_id: "branch",
  attention_events: [{ordinal: 1, from_branch_id: null, to_branch_id: "branch", after_message_id: null}],
  messages: [{message_id: "m1", ordinal: 2, branch_id: "branch", text: "Question"}, {message_id: "m2", ordinal: 3, branch_id: "branch", text: "Followup"}]};
async function reply(event_seq = 150, text = "Visible reply"): Promise<VisibleReply> {
  return {event_seq, event_hash: "c".repeat(64), human_session_id: "owner", investigator_id: "director", branch_id: "branch", purpose: "discussion",
    route: "synthetic-route", execution_id: "exec", attempt_id: "attempt", outcome_id: "outcome", request_sha256: "d".repeat(64), response_sha256: "e".repeat(64), response_artifact_sha256: "2".repeat(64),
    observed_status: "completed", normalized_status: "completed", current_execution_status: "completed", needs_reconciliation: false,
    text, text_size_bytes: new TextEncoder().encode(text).byteLength, text_sha256: await textDigest(text), text_omission: null};
}
async function fixture() {
  const events = await Promise.all(session.messages.map(async (message, index) => ({message_id: message.message_id, ordinal: message.ordinal,
    branch_id: message.branch_id, event_seq: index ? 300 : 100, event_hash: (index ? "f" : "1").repeat(64),
    text_sha256: await textDigest(message.text), text_bytes: new TextEncoder().encode(message.text).byteLength})));
  return {human_replies: {schema_version: 1, human_session_id: "owner", head, read_only: true, replies: [await reply()], pending: [],
    human_message_events: events, excluded_nonassembly_observations: 2, complete_delivery_asserted: false, scientific_agreement: "not_asserted"}};
}
test("timeline uses exact global creation/response events, not owner ordinals or current focus", async () => {
  const value = await fixture(), before = JSON.stringify(value);
  const result = await visibleRepliesProjection(value, session, branches);
  assert.equal(result.available, true);
  if (!result.available) return;
  assert.deepEqual(result.entries.map((entry) => [entry.kind, entry.event_seq]), [["owner", 100], ["reply", 150], ["owner", 300]]);
  assert.equal(result.excluded, 2);
  assert.equal(JSON.stringify(value), before);
  const again = await visibleRepliesProjection(value, {...session, focus_branch_id: null}, branches);
  assert.deepEqual(again, result); // Current focus never reassigns any historical entry.
});

test("missing exact map retains owner-only view; malformed proof never fabricates partial interleaving", async () => {
  const value = await fixture();
  const missing = structuredClone(value) as Record<string, any>; delete missing.human_replies.human_message_events;
  for (const bad of [{}, missing, {...value, human_replies: {...value.human_replies, human_message_events: []}}])
    assert.equal((await visibleRepliesProjection(bad, session, branches)).available, false);
  for (const patch of [{message_id: "other"}, {ordinal: 1}, {branch_id: null}, {text_bytes: 99}, {text_sha256: head},
    {event_seq: 150}, {event_seq: 0}, {event_seq: Number.MAX_SAFE_INTEGER + 1}, {event_hash: "c".repeat(64)}]) {
    const changed = structuredClone(value); Object.assign(changed.human_replies.human_message_events[0], patch);
    assert.equal((await visibleRepliesProjection(changed, session, branches)).available, false);
  }
  const inverted = structuredClone(value); inverted.human_replies.human_message_events[0].event_seq = 400;
  assert.equal((await visibleRepliesProjection(inverted, session, branches)).available, false);
});

test("reply projection requires owner/head, exact bytes/digest, unique events and complete disclaimers", async () => {
  const value = await fixture();
  for (const patch of [{head: newer}, {human_session_id: "other"}, {read_only: false}, {complete_delivery_asserted: true},
    {scientific_agreement: "agreed"}, {replies: Array(257).fill(value.human_replies.replies[0])}]) {
    assert.equal((await visibleRepliesProjection({human_replies: {...value.human_replies, ...patch}}, session, branches)).available, false);
  }
  for (const patch of [{human_session_id: "other"}, {branch_id: "foreign"}, {event_hash: "bad"}, {text: "changed"},
    {text: "\uD800"}, {text_size_bytes: 1}, {text_sha256: head}, {text_omission: "truncated"}, {normalized_status: "uncertain"},
    {response_artifact_sha256: undefined}, {response_artifact_sha256: null}, {response_sha256: null}]) {
    const changed = structuredClone(value); Object.assign(changed.human_replies.replies[0], patch);
    assert.equal((await visibleRepliesProjection(changed, session, branches)).available, false);
  }
  assert.equal((await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [value.human_replies.replies[0], value.human_replies.replies[0]]}}, session, branches)).available, false);
});

test("uncertain/refused/incomplete, shared-budget omission and pending dispatch remain distinct", async () => {
  const value = await fixture();
  const uncertain = {...await reply(), observed_status: "uncertain", normalized_status: "uncertain", needs_reconciliation: true,
    text: null, text_sha256: null, text_size_bytes: null, response_sha256: null, text_omission: "unverified_or_uncertain", complete_text_outcome_id: null};
  const pending = {investigator_id: "director", branch_id: "branch", execution_id: "exec", attempt_id: "attempt", request_sha256: "d".repeat(64),
    claim_event_seq: 120, status: "uncertain", needs_reconciliation: true, text_available: false};
  const result = await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [uncertain], pending: [pending]}}, session, branches);
  assert.equal(result.available, true);
  if (result.available) { assert.equal(result.pending[0].status, "uncertain"); assert.equal(result.entries[1].kind === "reply" && result.entries[1].reply.text, null); }
  const tooLarge = await reply(150, "x".repeat(65537));
  assert.equal((await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [tooLarge]}}, session, branches)).available, false);
  const omitted = {...tooLarge, text: null, text_omission: "snapshot_text_budget", complete_text_outcome_id: "outcome"};
  assert.equal((await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [omitted]}}, session, branches)).available, true);
  for (const normalized_status of ["refused", "incomplete"]) {
    const normalized = {...await reply(), normalized_status};
    const view = await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [normalized]}}, session, branches);
    assert.equal(view.available && view.entries[1].kind === "reply" && view.entries[1].reply.normalized_status, normalized_status);
  }
});

test("private and unknown fields are never projected into conversation DTOs", async () => {
  const value = await fixture();
  const result = await visibleRepliesProjection({human_replies: {...value.human_replies, private_continuation: "PRIVATE_SENTINEL",
    replies: [{...value.human_replies.replies[0], raw_response: "PRIVATE_SENTINEL", tools: "PRIVATE_SENTINEL"}],
    human_message_events: value.human_replies.human_message_events.map((item) => ({...item, authorization: "PRIVATE_SENTINEL"}))}}, session, branches);
  assert.equal(result.available, true); assert.equal(JSON.stringify(result).includes("PRIVATE_SENTINEL"), false);
});

test("missing transport acknowledgement retains uncertain metadata and pending work without a text accessor", async () => {
  const value = await fixture();
  const uncertain = {...await reply(), observed_status: "uncertain", normalized_status: "uncertain", current_execution_status: "uncertain",
    response_artifact_sha256: null, response_sha256: null, text: null, text_sha256: null, text_size_bytes: null,
    text_omission: "unverified_or_uncertain" as const, complete_text_outcome_id: null};
  const pending = {investigator_id: "director", branch_id: "branch", execution_id: "exec", attempt_id: "attempt", request_sha256: "d".repeat(64),
    claim_event_seq: 120, status: "uncertain", needs_reconciliation: true, text_available: false};
  const result = await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [uncertain], pending: [pending]}}, session, branches);
  assert.equal(result.available, true);
  if (result.available) {
    assert.equal(result.pending.length, 1);
    assert.equal(result.entries[1].kind === "reply" && result.entries[1].reply.response_artifact_sha256, null);
  }
  const previous = globalThis.fetch; let calls = 0;
  globalThis.fetch = async () => {calls++; throw new Error("No transport or artifact request is allowed");};
  try {await assert.rejects(getVisibleReply("synthetic-token", uncertain, head, new AbortController().signal)); assert.equal(calls, 0);}
  finally {globalThis.fetch = previous;}
});

test("transport uncertainty with no consumed response event is pending activity, never a fabricated reply", async () => {
  const value = await fixture();
  const pending = {investigator_id: "director", branch_id: "branch", execution_id: "exec", attempt_id: "attempt", request_sha256: "d".repeat(64),
    claim_event_seq: 120, status: "uncertain", needs_reconciliation: true, text_available: false, text: "PRIVATE_UNVERIFIED"};
  const result = await visibleRepliesProjection({human_replies: {...value.human_replies, replies: [], pending: [pending]}}, session, branches);
  assert.equal(result.available, true);
  if (result.available) {
    assert.deepEqual(result.entries.map((entry) => entry.kind), ["owner", "owner"]);
    assert.equal(result.pending.length, 1); assert.equal(result.pending[0].status, "uncertain");
    assert.equal(JSON.stringify(result).includes("PRIVATE_UNVERIFIED"), false);
  }
});

test("complete text verifies immutable identity and digest, with a separately identified newer read", async () => {
  const original = await reply(150, "<script>literal text, never HTML</script>");
  const omitted = {...original, text: null, text_omission: "snapshot_text_budget" as const};
  const full = {schema_version: 1, read_only: true, complete_normalized_text: true, head: newer, ...original, private_response: "PRIVATE_SENTINEL"};
  const result = await validateCompleteReply(full, omitted, head);
  assert.deepEqual(result, {text: original.text, head: newer, snapshot_head: head, outcome_id: original.outcome_id});
  for (const patch of [{human_session_id: "other"}, {outcome_id: "other"}, {request_sha256: head}, {response_sha256: head},
    {response_artifact_sha256: head}, {event_seq: 151}, {event_hash: head}, {investigator_id: "other"}, {branch_id: "other"}, {purpose: "worker"}, {route: "other"},
    {text_sha256: head}, {text_size_bytes: 0}, {text: "changed"}, {normalized_status: "refused"}, {needs_reconciliation: true}, {head: "bad"},
    {complete_normalized_text: false}, {read_only: false}]) await assert.rejects(validateCompleteReply({...full, ...patch}, omitted, head), /Refresh the snapshot/);
  await assert.rejects(validateCompleteReply(full, {...omitted, text_omission: "unverified_or_uncertain"}, head));
});

test("complete reply accessor uses one authenticated inert outcome GET, never a response-artifact fetch", async () => {
  const original = await reply(), omitted = {...original, text: null, text_omission: "snapshot_text_budget" as const};
  const previous = globalThis.fetch; let calls = 0;
  globalThis.fetch = async (path, init) => {
    calls++; assert.equal(path, "/api/visible-replies/outcome"); assert.equal(init?.method, "GET");
    assert.equal(init?.cache, "no-store"); assert.equal(init?.credentials, "omit"); assert.equal(init?.redirect, "error");
    assert.deepEqual(init?.headers, {Authorization: "Bearer synthetic-token", Accept: "application/json"});
    return Response.json({schema_version: 1, read_only: true, complete_normalized_text: true, head, ...original});
  };
  try {
    const result = await getVisibleReply("synthetic-token", omitted, head, new AbortController().signal);
    assert.equal(result.text, original.text); assert.equal(calls, 1);
    await assert.rejects(getVisibleReply("", omitted, head, new AbortController().signal)); assert.equal(calls, 1);
    await assert.rejects(getVisibleReply("synthetic-token", {...omitted, outcome_id: "../artifact"}, head, new AbortController().signal)); assert.equal(calls, 1);
    globalThis.fetch = async () => new Response("PRIVATE_ERROR", {status: 409});
    await assert.rejects(getVisibleReply("synthetic-token", omitted, head, new AbortController().signal), (cause: Error) => !cause.message.includes("PRIVATE_ERROR"));
  } finally {globalThis.fetch = previous;}
});

test("superseded complete-text reads cannot publish after refresh, disconnect or unmount", async () => {
  const coordinator = new ReadCoordinator(); let finish!: (value: string) => void; let signal!: AbortSignal;
  const pending = coordinator.run((incoming) => {signal = incoming; return new Promise<string>((resolve) => {finish = resolve;});});
  coordinator.cancel(); assert.equal(signal.aborted, true); finish("old text"); assert.deepEqual(await pending, {current: false});
});
