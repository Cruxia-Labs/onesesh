import test from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { operatingQueueProjection } from "./operatingQueue.ts";
import { OperatingQueuePanel } from "./OperatingQueuePanel.ts";

// Public shape assembled by V3: human snapshot fields, replies, separate queue observation.
const queue = {ready: true, admissions_stopped: false, active_calls: 1, fatal: false,
  thread_alive: true, items: 3, states: {held: 1, returned: 2}, read_only: true,
  retry_authorized: false, scientific_cycle_complete: false};
const fixture = {schema_version: 1, read_only: true, head: "a".repeat(64), paused: false,
  questions: [], branches: [], models: [], runs: [], records: [], budget: {},
  human_replies: {head: "a".repeat(64)}, operating_queue: queue, background_work_via: "operating_enqueue"};
const render = (snapshot: unknown) => renderToStaticMarkup(createElement(OperatingQueuePanel,
  {state: operatingQueueProjection(snapshot)}));
test("V3 aggregate observation remains separate and renders held/returned limitations", () => {
  const state = operatingQueueProjection(fixture);
  assert.equal(state.phase, "observed");
  const html = render(fixture);
  for (const text of ["not an atomic snapshot", "not per investigation", "require reconciliation", "not scientific completion"])
    assert.ok(html.includes(text));
  assert.ok(!html.includes("button"));
});
test("legacy absence and malformed status render unknown without throwing", () => {
  assert.match(render({}), /not supplied.*unknown/);
  for (const bad of [null, {...queue, ready: 1}, {...queue, fatal: "secret"},
    {...queue, items: -1}, {...queue, active_calls: 2}, {...queue, items: 4},
    {...queue, states: {held: 1.5, returned: 1.5}}, {...queue, states: {private: 3}},
    {...queue, retry_authorized: true}, {...queue, scientific_cycle_complete: true},
    {...queue, states: {held: Number.MAX_SAFE_INTEGER, returned: 1}}]) {
    assert.deepEqual(operatingQueueProjection({...fixture, operating_queue: bad}), {phase: "unknown", reason: "invalid"});
    assert.match(render({...fixture, operating_queue: bad}), /could not be validated/);
  }
});
test("unknown private fields never enter projection or rendered markup", () => {
  const value = {...fixture, director_token: "PRIVATE-CREDENTIAL", operating_queue: {...queue, private_payload: "PRIVATE-PAYLOAD"}};
  assert.equal(JSON.stringify(operatingQueueProjection(value)).includes("PRIVATE"), false);
  assert.equal(render(value).includes("PRIVATE"), false);
});
test("valid empty queue does not assert scientific success", () => {
  const html = render({...fixture, operating_queue: {...queue, ready: false, active_calls: 0, items: 0, states: {}}});
  assert.match(html, /Retained items: 0/);
  assert.match(html, /not scientific completion/);
});
