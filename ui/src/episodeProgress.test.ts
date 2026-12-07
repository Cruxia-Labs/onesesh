import assert from "node:assert/strict";
import test from "node:test";
import {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {appendEpisodeProgress, episodeProgress, exactExecution, exactNanoUsd, PROGRESS_LIMITATIONS, type EpisodeProgress} from "./episodeProgress.ts";
import {RustConversationClient} from "./rustConversationApi.ts";

const scope = {generation: "generation", head: "a".repeat(64), session: "session", investigation: "investigation"};
function execution(id = "execution1") {
  return {execution_id: id, investigation_id: scope.investigation, version: 3, resource_class: "gpu", status: "uncertain",
    needs_reconciliation: true, hard_conflict: false, reservation_nano_usd: "12000000000", effective_hold_nano_usd: "3500000001",
    settled_spend_nano_usd: "8500000000", has_open_obligation: true, attempts: [{attempt_id: `attempt_${id}`, status: "start_consumed",
      settled: false, known_cost_nano_usd: null, collection: {entity_key: `remote_tiny_collection:collection_${id}`, collection_id: `collection_${id}`,
        outcome: "incomplete", verification: "retained_binding", origin: "remote"}}],
    recipient: {kind: "experiment_recipient", investigator_id: "scientist", human_delivery: "not_projected"}};
}
function rawPage(more = false, after: string | null = null) {
  const id = after === null ? "execution1" : "execution2";
  return {schema: "episode-progress/1", read_only: true, generation: scope.generation, head: scope.head,
    session_id: scope.session, investigation_id: scope.investigation, lab_paused: true,
    executions: {scope: "current_scientific_executions", coverage: more || after !== null ? "page" : "complete", limit: 32,
      after, has_more: more, next_cursor: more ? {generation: scope.generation, head: scope.head, after_execution_id: id} : null,
      items: [execution(id)]}, queue: {coverage: "partial", limit: 64, items: [{item_id: "queue1", status: "held"}]}, limitations: [...PROGRESS_LIMITATIONS]};
}
function parsed(raw = rawPage(), after: string | null = null): EpisodeProgress {
  const result = episodeProgress(raw, scope, after); assert.equal(result.status, "available");
  assert.ok(result.status === "available"); return result.value;
}

test("OLMo completion exposes the retained stage reference while the hold stays open", () => {
  const page = rawPage(), row = execution();
  const id = `${"c".repeat(64)}-inspector`;
  const collection = {entity_key: `olmo_stage_readback:${id}`, collection_id: id, outcome: "completed",
    verification: "retained_binding", origin: "olmo"};
  const attempt = {...row.attempts[0], status: "completed", collection};
  const completed = {...row, status: "completed", needs_reconciliation: false, settled_spend_nano_usd: "0", attempts: [attempt]};
  const read = (item: unknown) => episodeProgress({...page, executions: {...page.executions, items: [item]}}, scope);
  const projected = read(completed);
  assert.ok(projected.status === "available");
  const result = projected.value.executions[0];
  assert.equal(result.attempts[0].collection?.entityKey, collection.entity_key);
  assert.equal(result.attempts[0].knownCost, null);
  assert.equal(result.hasOpenObligation, true);
  for (const mismatch of [{...completed, resource_class: "cpu"},
    {...completed, attempts: [{...attempt, collection: {...collection, entity_key: `remote_tiny_collection:${id}`}}]},
    {...completed, attempts: [{...attempt, collection: {...collection, outcome: "incomplete"}}]},
    {...completed, attempts: [{...attempt, status: "start_consumed"}]}]) {
    assert.equal(read(mismatch).status, "unavailable");
  }
});

test("progress retains exact scoped stages, holds, collection ownership and explicit coverage", () => {
  const value = parsed();
  assert.equal(value.executions[0].status, "uncertain"); assert.equal(value.executions[0].effectiveHold, "3500000001");
  assert.equal(value.executions[0].attempts[0].collection?.outcome, "incomplete");
  assert.equal(value.executions[0].recipient.investigatorId, "scientist"); assert.equal(value.queue.coverage, "partial");
  assert.equal(value.executions[0].pendingTraining, undefined);
  assert.equal("totalObligations" in value, false); assert.equal("complete" in value, false);
  assert.equal(exactNanoUsd("3500000001"), "$3.500000001");
  assert.equal(exactNanoUsd("9007199254740993123456789"), "$9007199254740993.123456789");
  assert.equal(exactNanoUsd("0"), "$0");
});
test("absent, foreign or malformed progress remains unknown without invented zero counts", () => {
  assert.deepEqual(episodeProgress(undefined, scope), {status: "unavailable", reason: "not_supplied"});
  const raw = rawPage();
  for (const changed of [{head: "b".repeat(64)}, {generation: "other"}, {session_id: "other"}, {investigation_id: "other"}, {read_only: false},
    {limitations: []}, {executions: {...raw.executions, coverage: "complete", has_more: true}}, {queue: {...raw.queue, coverage: "unknown"}}]) {
    assert.deepEqual(episodeProgress({...raw, ...changed}, scope), {status: "unavailable", reason: "invalid_or_conflicting"});
  }
  for (const row of [{...execution(), investigation_id: "other"}, {...execution(), effective_hold_nano_usd: 3500000001},
    {...execution(), settled_spend_nano_usd: "01"}, {...execution(), status: "verified"},
    {...execution(), recipient: {...execution().recipient, human_delivery: "delivered"}}]) {
    assert.equal(episodeProgress({...raw, executions: {...raw.executions, items: [row]}}, scope).status, "unavailable");
  }
  assert.equal(episodeProgress({...raw, executions: {...raw.executions, items: [execution(), execution()]}}, scope).status, "unavailable");
});
function nativeUnsent() {
  const row = execution("selected");
  return {...row, resource_class: "investigator", status: "cancelled_unsent", attempts: [{...row.attempts[0], status: "cancelled_unsent",
    collection: null, reconciliation: {entity_key: "provider_unsent:closure01", outcome: "cancelled_unsent", verification: "retained_binding"}}]};
}
function rawExact(row = nativeUnsent()) {
  return {schema: "episode-execution-progress/1", read_only: true, generation: scope.generation, head: scope.head,
    session_id: scope.session, investigation_id: scope.investigation, execution: row, limitations: [...PROGRESS_LIMITATIONS]};
}
test("page and exact reads preserve a verified unsent closure without assigning it a collection", () => {
  const row = nativeUnsent(), raw = rawPage(), exact = rawExact();
  const fromPage = (item: unknown) => episodeProgress({...raw, executions: {...raw.executions, items: [item]}}, scope);
  const page = fromPage(row);
  assert.ok(page.status === "available");
  assert.deepEqual(exactExecution(exact, scope, row.execution_id), page.value.executions[0]);
  assert.equal(page.value.executions[0].attempts[0].unsentClosure, "provider_unsent:closure01");
  for (const change of [{generation: "other"}, {head: "b".repeat(64)}, {session_id: "foreign"}, {investigation_id: "foreign"},
    {execution: {...row, investigation_id: "foreign"}}, {execution: {...row, execution_id: "other"}}, {read_only: false}, {limitations: []}]) {
    assert.throws(() => exactExecution({...exact, ...change}, scope, row.execution_id));
  }
  const attempt = row.attempts[0];
  for (const change of [{reconciliation: undefined}, {collection: execution().attempts[0].collection},
    {reconciliation: {...attempt.reconciliation, entity_key: "provider_collection:closure01"}},
    {reconciliation: {...attempt.reconciliation, verification: "assumed"}},
    {reconciliation: {...attempt.reconciliation, outcome: "completed"}}]) {
    const invalid = {...row, attempts: [{...attempt, ...change}]};
    assert.equal(fromPage(invalid).status, "unavailable");
    assert.throws(() => exactExecution({...exact, execution: invalid}, scope, row.execution_id));
  }
});
test("training diagnostic requires the investigator's exhausted allowance", () => {
  const raw = rawPage(), row = execution();
  const investigator = {...row, resource_class: "investigator", recipient: {...row.recipient, kind: "investigator_request"}};
  const diagnostic = {reason: "investigator_response_allowance_exhausted", consumed_responses: 4, allowance: 4};
  const read = (item: object) => episodeProgress({...raw, executions: {...raw.executions, items: [item]}}, scope);
  const valid = read({...investigator, pending_training: diagnostic});
  assert.ok(valid.status === "available");
  assert.deepEqual(valid.value.executions[0].pendingTraining, {consumedResponses: 4, allowance: 4});
  for (const invalid of [{...row, pending_training: diagnostic}, {...investigator, pending_training: {...diagnostic, allowance: 5}},
    {...investigator, pending_training: {...diagnostic, consumed_responses: 5}},
    {...investigator, pending_training: {...diagnostic, reason: "all_checks_passed"}}]) {
    assert.equal(read(invalid).status, "unavailable");
  }
});
test("cursor pages cannot merge changed heads, scopes, duplicates, or differing queue snapshots", () => {
  const first = parsed(rawPage(true)), second = parsed(rawPage(false, "execution1"), "execution1");
  const all = appendEpisodeProgress(first, second, first.executions);
  assert.deepEqual(all.map(row => row.id), ["execution1", "execution2"]); assert.equal(second.hasMore, false);
  for (const change of [{head: "b".repeat(64)}, {investigation: "other"}, {after: "wrong"}, {labPaused: false},
    {queue: {coverage: "complete" as const, items: []}}, {executions: first.executions}])
    assert.throws(() => appendEpisodeProgress(first, {...second, ...change}, first.executions));
  const raw = rawPage(true);
  assert.equal(episodeProgress({...raw, executions: {...raw.executions, next_cursor: {...raw.executions.next_cursor, after_execution_id: "wrong"}}}, scope).status, "unavailable");
});
test("page transport sends only scoped authenticated GET and rejects a changed-head response", async () => {
  const first = parsed(rawPage(true)), calls: string[] = [];
  let changed = false;
  const client = new RustConversationClient("synthetic-progress", async (path, init) => {
    calls.push(path); assert.equal(init.method, "GET"); assert.equal(init.body, undefined); assert.equal(init.credentials, "omit");
    assert.equal(init.cache, "no-store"); assert.equal(init.redirect, "error");
    assert.equal(new Headers(init.headers).get("authorization"), "Bearer synthetic-progress");
    const raw = rawPage(false, "execution1"); return Response.json(changed ? {...raw, head: "b".repeat(64)} : raw);
  });
  const next = await client.readProgressPage(first, new AbortController().signal);
  assert.equal(next.executions[0].id, "execution2");
  assert.deepEqual(calls, [`/v2/sessions/session/investigations/investigation/progress?generation=generation&expected_head=${scope.head}&after_execution_id=execution1`]);
  changed = true; await assert.rejects(() => client.readProgressPage(first, new AbortController().signal));
});
test("rendered work separates stages, accounting, partial coverage and unknown completion", async () => {
  const {registerHooks} = await import("node:module"), {readFileSync} = await import("node:fs"), {default: typescript} = await import("typescript");
  const component = new URL("./EpisodeProgressPanel.tsx", import.meta.url).href;
  const hook = registerHooks({load(url, context, next) {
    if (url !== component) return next(url, context);
    return {format: "module", source: typescript.transpileModule(readFileSync(new URL(url), "utf8"), {
      compilerOptions: {jsx: typescript.JsxEmit.ReactJSX, module: typescript.ModuleKind.ESNext, target: typescript.ScriptTarget.ES2022},
      fileName: new URL(url).pathname}).outputText, shortCircuit: true};
  }});
  try {
    const {EpisodeProgressView, EpisodeProgressPanel, SelectedExecutionPanel} = await import("./EpisodeProgressPanel.tsx");
    const page = parsed(rawPage(true)), html = renderToStaticMarkup(createElement(EpisodeProgressView, {page, executions: page.executions}));
    for (const text of ["uncertain", "Open work or accounting obligation", "Original reservation", "Still held", "$3.500000001", "Reconciliation required", "Read more execution states",
      "queue view is partial", "human delivery and scientific completion are not covered", "retained execution/attempt binding"])
      assert.ok(html.includes(text), text);
    assert.ok(!html.includes("episode complete"));
    assert.ok(!html.includes("training is waiting"));
    const target = exactExecution(rawExact(), scope, "selected");
    const selected = renderToStaticMarkup(createElement(SelectedExecutionPanel, {selected: {status: "available", id: "selected", value: target}}));
    for (const term of ['aria-label="Selected execution"', "attempt_selected", "Cancelled before send", "provider_unsent:closure01", "Still held", "<details open"]) assert.ok(selected.includes(term), term);
    const missing = renderToStaticMarkup(createElement(SelectedExecutionPanel, {selected: {status: "unavailable", id: "absent", reason: "missing"}}));
    assert.ok(missing.includes("absent") && !missing.includes("Still held") && !missing.includes("<button"));
    const training = renderToStaticMarkup(createElement(EpisodeProgressView, {page, executions: [{
      ...page.executions[0], resource: "investigator", recipient: {kind: "investigator_request", investigatorId: "scientist"},
      pendingTraining: {consumedResponses: 4, allowance: 4}}]}));
    assert.match(training, /used 4 of 4 replies/);
    assert.match(training, /extend its response allowance/);
    const unknown = renderToStaticMarkup(createElement(EpisodeProgressPanel, {state: {status: "unavailable", reason: "not_supplied"}, busy: false,
      onInvalidate: () => {throw new Error("No invalidation during render");}, run: async () => {throw new Error("No request during render");}}));
    assert.ok(unknown.includes("unknown")); assert.ok(!unknown.includes("0 current"));
  } finally {hook.deregister();}
});
