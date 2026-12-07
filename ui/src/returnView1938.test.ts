/** Authored1938 tests: generated DTO joins and a bounded nonvisual static render.
 * No backend, model, database, request, browser, native work or deployment proof.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { readFile } from "node:fs/promises";
import { conversationProjection } from "./oneseshProjection.ts";
import { returnViewProjection } from "./returnView.ts";
import { parseSnapshot } from "./model.ts";

const head = "f".repeat(64), owner = "owner-return-1938", branch = "branch-a", planHash = "a".repeat(64);
const plan = {objective: "Compare fresh development results", allowed_spec_ids: ["spec-return"], resources: ["cpu"], max_reservation_nano_usd: 1_000_000_000};
const limitations = ["current_work_not_projected", "semantic_decisions_not_instrumented",
  "complete_delivery_not_established_by_arrival", "scientific_agreement_not_asserted"];
function result(name: string, seq: number) {
  return {outcome_id: name, execution_id: "exec-" + name, branch_id: branch,
    arrival_event_seq: seq, arrival_event_hash: String(seq % 10).repeat(64), seen: false,
    observed_status: "completed", current_execution_status: "completed", coordinator_accepted: true,
    needs_reconciliation: false, anomaly: false, acceptance_contested: false};
}
function fixture() {
  // Event hashes are distinct generated source labels, not authenticated events.
  const old = {...result("old-result", 15), arrival_event_hash: "1".repeat(64)};
  const away = {...result("away-result", 25), arrival_event_hash: "5".repeat(64)};
  const late = {...result("after-return-result", 45), arrival_event_hash: "6".repeat(64)};
  const all = [old, away, late];
  return {schema_version: 1, read_only: true, head, paused: false, coordinator_id: "c".repeat(64),
    configured_human_session_id: owner, questions: [{id: "question-a", text: "How do fresh results change the plan?"}],
    branches: [{id: branch, title: "Memory study", question_id: "question-a"}, {id: "branch-b", title: "A different question"}],
    models: [], runs: [], records: [], budget: {},
    supported_read_models: {schema: "onesesh-supported-read-models/1", human_continuity: "onesesh-continuity/1"},
    supported_return_read_models: {schema: "onesesh-return-support/1", human_return: "onesesh-return/1"},
    human_session: {schema_version: 1, session_id: owner, head, read_only: true, version: 5, focus_branch_id: branch as string | null,
      messages: [{message_id: "message-a", branch_id: branch, text: "Keep the original study running.", ordinal: 2},
        {message_id: "message-b", branch_id: "branch-b", text: "Explore this other question.", ordinal: 4}],
      attention_events: [{ordinal: 1, from_branch_id: null as string | null, to_branch_id: branch as string | null, after_message_id: null as string | null},
        {ordinal: 3, from_branch_id: branch, to_branch_id: "branch-b", after_message_id: "message-a"},
        {ordinal: 5, from_branch_id: "branch-b", to_branch_id: branch, after_message_id: "message-b"}]},
    investigation_modes: [{schema_version: 1, branch_id: branch, mode: "Execution", version: 3, plan_digest: planHash},
      {schema_version: 1, branch_id: "branch-b", mode: "Planning", version: 0, plan_digest: null}],
    human_results: {schema_version: 1, read_only: true, session_id: owner, head,
      arrivals: all.map((row, index) => ({...row, ordinal: index + 1, scientific_agreement: "not_asserted",
        scientific_verification: "not_established_by_arrival", artifacts: [], restricted_or_missing_artifact_count: 0}))},
    human_return: {schema: "onesesh-return/1", human_session_id: owner, head, read_only: true,
      availability: "available", reason: null as string | null, branch_id: branch as string | null,
      question: {question_id: "question-a", text: "How do fresh results change the plan?"} as object | null,
      interval: {departure: {event_seq: 20, event_hash: "2".repeat(64), human_ordinal: 3, after_message_id: "message-a"},
        returned: {event_seq: 40, event_hash: "4".repeat(64), human_ordinal: 5, after_message_id: "message-b"}} as object | null,
      current: {mode: "Execution", mode_version: 3, plan_digest: planHash, accepted_plan: {...plan}, unseen_results: all,
        work_association: "not_projected"} as object | null,
      changes: {results: [away], modes: [{event_seq: 28, event_hash: "8".repeat(64), mode: "Planning", mode_version: 2, plan_digest: planHash},
        {event_seq: 30, event_hash: "3".repeat(64), mode: "Execution", mode_version: 3, plan_digest: planHash}],
        plans: [{event_seq: 28, event_hash: "8".repeat(64), mode_version: 2, plan_digest: planHash}]} as object | null,
      limitations: [...limitations]}};
}
// Generated mutable fixture only. The production adapter receives unknown.
type Fixture = ReturnType<typeof fixture>;
const read = (raw: Fixture) => returnViewProjection(parseSnapshot(raw), conversationProjection(raw));
const refused = {phase: "unavailable", reason: "invalid_or_conflicting"};

test("a result arriving during another investigation appears only in its owner's return interval", () => {
  const focusedElsewhere = fixture();
  focusedElsewhere.human_session.attention_events.pop();
  focusedElsewhere.human_session.version = 4;
  focusedElsewhere.human_session.focus_branch_id = "branch-b";
  focusedElsewhere.human_results.arrivals.pop(); // The after-return result has not arrived yet.
  Object.assign(focusedElsewhere.human_return, {branch_id: "branch-b", availability: "unavailable", reason: "no_prior_departure",
    question: null, interval: null, changes: null, current: {mode: "Planning", mode_version: 0, plan_digest: null,
      accepted_plan: null, unseen_results: [], work_association: "not_projected"}});
  const other = read(focusedElsewhere);
  assert.ok(other.phase === "ready");
  assert.deepEqual(other.value.current?.unseen_results, []);

  const back = fixture();
  const arrived = read(back);
  assert.ok(arrived.phase === "ready");
  assert.deepEqual(arrived.value.changes?.results.map(r => r.outcome_id), ["away-result"]);
  assert.equal(arrived.value.changes?.results[0].seen, false);

  // The current unseen list still places this result inside the explicit absence.
  // A partial recap would otherwise tell the operator that nothing arrived.
  back.human_return.changes = {results: [], modes: [], plans: []};
  assert.deepEqual(read(back), refused);
});

test("1938 exact same-head return uses event interval, not unseen state or mixed ordinals", () => {
  const raw = fixture(), before = JSON.stringify(raw), projected = read(raw);
  assert.equal(projected.phase, "ready");
  if (projected.phase === "ready") {
    assert.equal(projected.value.availability, "available");
    assert.deepEqual(projected.value.changes?.results.map((row) => row.outcome_id), ["away-result"]);
    assert.deepEqual(projected.value.current?.unseen_results.map((row) => row.outcome_id), ["old-result", "away-result", "after-return-result"]);
    assert.equal(projected.value.interval?.departure.human_ordinal, 3);
    assert.equal(projected.value.interval?.departure.event_seq, 20);
  }
  assert.equal(JSON.stringify(raw), before);
  assert.deepEqual(read(raw), read(raw));
});

test("1938 second departure excludes the earlier still-unseen arrival without marking it seen", () => {
  const raw: any = fixture();
  raw.human_session.version = 7;
  raw.human_session.attention_events.push({ordinal: 6, from_branch_id: branch, to_branch_id: "branch-b", after_message_id: "message-b"},
    {ordinal: 7, from_branch_id: "branch-b", to_branch_id: branch, after_message_id: "message-b"});
  raw.human_return.interval = {departure: {event_seq: 50, event_hash: "b".repeat(64), human_ordinal: 6, after_message_id: "message-b"},
    returned: {event_seq: 60, event_hash: "d".repeat(64), human_ordinal: 7, after_message_id: "message-b"}};
  raw.human_return.changes = {results: [], modes: [], plans: []};
  const state = read(raw);
  assert.equal(state.phase, "ready");
  if (state.phase === "ready") {
    assert.equal(state.value.changes?.results.length, 0);
    assert.equal(state.value.current?.unseen_results.length, 3);
  }
  assert.ok(raw.human_results.arrivals.every((row: any) => !row.seen));
});

test("1938 a newly arrived seen or now-contested result retains both independent facts", () => {
  const raw: any = fixture(), arrival = raw.human_results.arrivals[1];
  Object.assign(arrival, {seen: true, needs_reconciliation: true, acceptance_contested: true, current_execution_status: "uncertain"});
  Object.assign(raw.human_return.changes.results[0], {seen: true, needs_reconciliation: true, acceptance_contested: true,
    current_execution_status: "uncertain"});
  raw.human_return.current.unseen_results.splice(1, 1);
  const state = read(raw);
  assert.equal(state.phase, "ready");
  if (state.phase === "ready") {
    assert.equal(state.value.changes?.results[0].seen, true);
    assert.equal(state.value.changes?.results[0].needs_reconciliation, true);
    assert.equal(state.value.current?.unseen_results.length, 2);
  }
});

test("1938 unsupported declaration is unavailable and cannot extend strict existing read support", () => {
  const raw: any = fixture(), oldSupport = JSON.stringify(raw.supported_read_models);
  delete raw.supported_return_read_models;
  assert.deepEqual(read(raw), {phase: "unavailable", reason: "not_supplied"});
  raw.supported_owner_commands = ["human_return"];
  assert.deepEqual(read(raw), {phase: "unavailable", reason: "not_supplied"});
  assert.equal(JSON.stringify(raw.supported_read_models), oldSupport);
  for (const support of [null, {}, {schema: "onesesh-return-support/1", human_return: "other"},
    {...fixture().supported_return_read_models, dispatch: true}])
    assert.deepEqual(read({...fixture(), supported_return_read_models: support} as any), refused);
});

test("1938 mixed owner, focus, revision, current mode or result status refuses", () => {
  for (const mutate of [
    (raw: any) => {raw.human_return.human_session_id = "other";},
    (raw: any) => {raw.human_return.head = "b".repeat(64);},
    (raw: any) => {raw.human_return.branch_id = "branch-b";},
    (raw: any) => {raw.human_return.current.mode = "Planning";},
    (raw: any) => {raw.human_return.current.mode_version++;},
    (raw: any) => {raw.human_return.current.plan_digest = "b".repeat(64);},
    (raw: any) => {raw.human_return.changes.results[0].current_execution_status = "failed";},
    (raw: any) => {raw.human_return.current.unseen_results.pop();},
  ]) {const raw = fixture(); mutate(raw); assert.deepEqual(read(raw), refused);}
});

test("1938 stale or forged focus boundaries and out-of-interval events refuse rather than fall back", () => {
  for (const mutate of [
    (raw: any) => {raw.human_return.interval.departure.human_ordinal = 1;},
    (raw: any) => {raw.human_return.interval.returned.after_message_id = "message-a";},
    (raw: any) => {raw.human_return.interval.returned.event_seq = 19;},
    (raw: any) => {raw.human_return.interval.departure.event_hash = "not-a-hash";},
    (raw: any) => {raw.human_return.changes.results[0].arrival_event_seq = 20;},
    (raw: any) => {raw.human_return.changes.modes[0].event_seq = 40;},
    (raw: any) => {raw.human_return.changes.plans[0].event_hash = "9".repeat(64);},
    (raw: any) => {raw.human_return.changes.plans[0].plan_digest = "b".repeat(64);},
    (raw: any) => {raw.human_return.changes.modes[1].event_hash = raw.human_return.interval.departure.event_hash;},
    (raw: any) => {raw.human_return.changes.results.push(raw.human_return.changes.results[0]);},
  ]) {const raw = fixture(); mutate(raw); assert.deepEqual(read(raw), refused);}
});

test("1938 first visit and General conversation are explicit, not zero-change success", () => {
  const first: any = fixture();
  first.human_session.version = 2;
  first.human_session.messages.splice(1);
  first.human_session.attention_events.splice(1);
  Object.assign(first.human_return, {availability: "unavailable", reason: "no_prior_departure", interval: null, changes: null});
  assert.equal(read(first).phase, "ready");
  const falseFirst: any = fixture();
  Object.assign(falseFirst.human_return, {availability: "unavailable", reason: "no_prior_departure", interval: null, changes: null});
  assert.deepEqual(read(falseFirst), refused);
  const general: any = fixture();
  general.human_session.version = 6; general.human_session.focus_branch_id = null;
  general.human_session.attention_events.push({ordinal: 6, from_branch_id: branch, to_branch_id: null, after_message_id: "message-b"});
  Object.assign(general.human_return, {availability: "not_applicable", reason: "general_conversation", branch_id: null,
    question: null, interval: null, current: null, changes: null});
  const projected = read(general);
  assert.equal(projected.phase, "ready");
  if (projected.phase === "ready") assert.equal(projected.value.availability, "not_applicable");
});

test("1938 absent human session is bound to the configured owner and supplies no invented history", () => {
  const raw: any = fixture(); raw.human_session = null;
  Object.assign(raw.human_return, {availability: "unavailable", reason: "no_human_session", branch_id: null,
    question: null, interval: null, current: null, changes: null});
  assert.equal(returnViewProjection(raw, null).phase, "ready");
  assert.deepEqual(returnViewProjection({...raw, human_session: fixture().human_session}, null), refused);
  raw.human_return.human_session_id = "other";
  assert.deepEqual(returnViewProjection(raw, null), refused);
});

test("1938 unknown private fields are stripped; reads cannot fetch or change authority", () => {
  const raw: any = fixture(), before = JSON.stringify(raw), original = globalThis.fetch;
  globalThis.fetch = async () => {throw new Error("No requests in return projection");};
  try {
    raw.human_return.private_continuation = "PRIVATE_MARKER";
    raw.human_return.changes.results[0].credential = "PRIVATE_MARKER";
    const projected = read(raw);
    assert.equal(projected.phase, "ready");
    assert.equal(JSON.stringify(projected).includes("PRIVATE_MARKER"), false);
    delete raw.human_return.private_continuation; delete raw.human_return.changes.results[0].credential;
    assert.equal(JSON.stringify(raw), before);
  } finally {globalThis.fetch = original;}
});

test("1938 actual panel static render separates interval deltas, unseen results and unknown work", async () => {
  // Exact installed-tool pattern from1656: transpile only this TSX in memory,
  // omit its exact CSS import for a nonvisual/nonmounted SSR assertion.
  const {registerHooks} = await import("node:module");
  const {readFileSync} = await import("node:fs");
  const {default: typescript} = await import("typescript");
  const component = new URL("./ReturnViewPanel.tsx", import.meta.url).href;
  const stylesheet = new URL("./ReturnViewPanel.css", import.meta.url).href;
  const compiled: string[] = [];
  const hook = registerHooks({load(url, context, next) {
    if (url === stylesheet) return {format: "module", source: "export {};", shortCircuit: true};
    if (url !== component) return next(url, context);
    compiled.push(url);
    return {format: "module", source: typescript.transpileModule(readFileSync(new URL(url), "utf8"), {
      compilerOptions: {jsx: typescript.JsxEmit.ReactJSX, module: typescript.ModuleKind.ESNext,
        target: typescript.ScriptTarget.ES2022}, fileName: new URL(url).pathname,
    }).outputText, shortCircuit: true};
  }});
  const original = globalThis.fetch; let requests = 0;
  globalThis.fetch = async () => {requests++; throw new Error("Static rendering cannot request work");};
  try {
    const {ReturnViewPanel} = await import("./ReturnViewPanel.tsx");
    const state = read(fixture()), before = JSON.stringify(state);
    const html = renderToStaticMarkup(createElement(ReturnViewPanel, {state, branchLabels: {[branch]: "Memory study"}}));
    for (const text of ["What changed while you were away", "New since leaving", "Event 20", "Event 40",
      "Current state and obligations", "before, during or after", "not projected", "Result sources"])
      assert.ok(html.includes(text));
    assert.ok(html.indexOf("New since leaving") < html.indexOf("Current state and obligations"));
    assert.ok(!/<button|<form|<input|<textarea|href=/.test(html));
    assert.equal(JSON.stringify(state), before); assert.equal(requests, 0);
    assert.deepEqual(compiled, [component]);
    const missing = renderToStaticMarkup(createElement(ReturnViewPanel, {state: {phase: "unavailable", reason: "not_supplied"}}));
    assert.ok(missing.includes("unknown")); assert.ok(!missing.includes("New since leaving"));
  } finally {globalThis.fetch = original; hook.deregister();}
});

test("1938 App integrates one memoized read after the conversation without new command plumbing", async () => {
  const source = await readFile(new URL("./App.tsx", import.meta.url), "utf8");
  assert.match(source, /useMemo\(\(\) => returnViewProjection\(model\?\.snapshot, conversation\), \[model, conversation\]\)/);
  assert.match(source, /<ReturnViewPanel state=\{returnView\}/);
  assert.ok(source.indexOf("<ReturnViewPanel") > source.indexOf("<OneSeshView"));
  assert.ok(source.indexOf("<ReturnViewPanel") < source.indexOf("<OwnerContinuityPanel"));
  const adapter = await readFile(new URL("./returnView.ts", import.meta.url), "utf8");
  assert.doesNotMatch(adapter, /\bfetch\s*\(|\buseEffect\s*\(|\bsetInterval\s*\(|\blocalStorage\b|Date\.now/);
});
