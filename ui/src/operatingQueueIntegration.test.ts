import test from "node:test";
import assert from "node:assert/strict";
import { conversationProjection } from "./oneseshProjection.ts";
import { operatingQueueProjection } from "./operatingQueue.ts";

// Assembled public contracts, not a captured live-service response.
function snapshot() {
  const head = "a".repeat(64);
  return {head, configured_human_session_id: "owner",
    human_session: {schema_version: 1, read_only: true, session_id: "owner", head,
      version: 2, focus_branch_id: "branch-a",
      messages: [{message_id: "message-a", text: "Continue the investigation", branch_id: "branch-a", ordinal: 2}],
      attention_events: [{ordinal: 1, from_branch_id: null, to_branch_id: "branch-a", after_message_id: null}]},
    branches: [{id: "branch-a", title: "Research"}],
    investigation_modes: [{schema_version: 1, branch_id: "branch-a", mode: "Exploration", version: 0, plan_digest: null}],
    operating_queue: {ready: true, admissions_stopped: false, active_calls: 0,
      fatal: false, thread_alive: true, items: 1, states: {held: 1},
      read_only: true, retry_authorized: false, scientific_cycle_complete: false},
    background_work_via: "operating_enqueue"};
}

test("valid conversation and separate queue observation coexist without merging authority or heads", () => {
  const value = snapshot();
  const before = JSON.stringify(value);
  const conversation = conversationProjection(value)!;
  const queue = operatingQueueProjection(value);
  assert.equal(conversation.session.head, value.head);
  assert.equal(conversation.investigations[0].mode, "exploration");
  assert.equal(conversation.investigations[0].work_status, undefined);
  assert.equal(queue.phase, "observed");
  assert.equal("head" in queue, false);
  assert.equal("background_work_via" in queue, false);
  assert.equal(JSON.stringify(value), before);
});

test("invalid queue cannot erase or change the independently validated conversation", () => {
  const value = snapshot();
  const expected = conversationProjection(value);
  const bad = {...value, operating_queue: {...value.operating_queue, items: 2}};
  assert.deepEqual(conversationProjection(bad), expected);
  assert.deepEqual(operatingQueueProjection(bad), {phase: "unknown", reason: "invalid"});
});

test("valid queue cannot bless a stale human snapshot", () => {
  const value = {...snapshot(), head: "b".repeat(64)};
  assert.equal(operatingQueueProjection(value).phase, "observed");
  assert.throws(() => conversationProjection(value), /same session and revision/);
});
