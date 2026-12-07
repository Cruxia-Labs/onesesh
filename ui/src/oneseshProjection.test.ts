import assert from "node:assert/strict";
import test from "node:test";
import { conversationProjection } from "./oneseshProjection.ts";

function snapshot() {
  return {
    head: "revision-a", configured_human_session_id: "owner",
    human_session: { schema_version: 1, read_only: true, session_id: "owner", head: "revision-a",
      version: 2, focus_branch_id: "branch-a",
      messages: [{ message_id: "message-a", text: "What changed?", branch_id: "branch-a", ordinal: 2 }],
      attention_events: [{ ordinal: 1, from_branch_id: null, to_branch_id: "branch-a", after_message_id: null }] },
    branches: [{ id: "branch-a", title: "Training result" }, { id: "branch-b", title: "Another question" }],
    investigation_modes: [{ schema_version: 1, branch_id: "branch-a", mode: "Execution" }],
  };
}

test("legacy and uncreated sessions remain absent without invented conversation", () => {
  assert.equal(conversationProjection({ head: "old" }), null);
  assert.equal(conversationProjection({ human_session: null }), null);
});

test("projects only retained human content and explicit modes without modifying snapshot", () => {
  const value = snapshot();
  const before = JSON.stringify(value);
  const result = conversationProjection({ ...value,
    human_session: { ...value.human_session, private_continuation: { text: "Never project this" } },
    private_continuation: { text: "Never project this" } });
  assert.equal(result?.session.messages[0].text, "What changed?");
  assert.equal(result?.investigations[0].mode, "execution");
  assert.equal(result?.investigations[1].mode, undefined);
  assert.equal(result?.investigations[0].work_status, undefined);
  assert.equal(JSON.stringify(value), before);
  assert.equal(JSON.stringify(result).includes("Never project this"), false);
});

test("refuses mismatched owner or revision instead of displaying stale associations", () => {
  assert.throws(() => conversationProjection({ ...snapshot(), head: "revision-b" }), /same session and revision/);
  assert.throws(() => conversationProjection({ ...snapshot(), configured_human_session_id: "other" }), /same session and revision/);
});

test("ambiguous, foreign and unknown mode records are rejected", () => {
  const value = snapshot();
  for (const modes of [
    [...value.investigation_modes, ...value.investigation_modes],
    [{ schema_version: 1, branch_id: "missing", mode: "Execution" }],
    [{ schema_version: 1, branch_id: "branch-a", mode: "Executing maybe" }],
  ]) assert.throws(() => conversationProjection({ ...value, investigation_modes: modes }));
});

function resultInbox() {
  return {schema_version: 1, session_id: "owner", head: "revision-a", read_only: true, arrivals: [{
    outcome_id: "outcome-a", execution_id: "execution-a", branch_id: "branch-a", ordinal: 1, seen: false,
    observed_status: "completed", current_execution_status: "completed", coordinator_accepted: true,
    needs_reconciliation: true, anomaly: false, acceptance_contested: true,
    scientific_verification: "not_established_by_arrival", scientific_agreement: "not_asserted",
    artifacts: [{sha256: "a".repeat(64), size_bytes: 12, purpose: "development", integrity: "not_checked_read_bound"}],
    restricted_or_missing_artifact_count: 1,
  }]};
}

test("operating projection retains independent mode version and truthful seen/integrity state only", () => {
  const value = {...snapshot(), investigation_modes: [{schema_version: 1, branch_id: "branch-a", mode: "Planning",
    version: 9, plan_digest: "b".repeat(64)}], human_results: resultInbox()};
  const before = JSON.stringify(value);
  const result = conversationProjection({...value, human_results: {...value.human_results,
    private_continuation: "PRIVATE_SENTINEL", arrivals: value.human_results.arrivals.map((item) => ({...item, raw_model_bytes: "PRIVATE_SENTINEL"}))}})!;
  assert.equal(result.session.version, 2);
  assert.equal(result.investigations[0].mode_version, 9);
  assert.equal(result.investigations[0].plan_digest, "b".repeat(64));
  assert.equal(result.results?.[0].seen, false);
  assert.equal(result.results?.[0].acceptance_contested, true);
  assert.equal(result.results?.[0].artifacts[0].integrity, "not_checked_read_bound");
  assert.equal(JSON.stringify(result).includes("PRIVATE_SENTINEL"), false);
  assert.equal(JSON.stringify(value), before);
  assert.equal(conversationProjection(snapshot())?.results, null);
});

test("operating projection fails closed on corrupt version, result routing, revision and agreement claims", () => {
  for (const mode of [
    {version: -1, plan_digest: null}, {version: 0.5, plan_digest: null}, {version: 0, plan_digest: "unknown"},
    {version: 0, plan_digest: null}, // Execution without an accepted plan.
  ]) assert.throws(() => conversationProjection({...snapshot(), investigation_modes: [{schema_version: 1, branch_id: "branch-a", mode: "Execution", ...mode}]}));
  for (const patch of [{head: "stale"}, {session_id: "other"}, {read_only: false}])
    assert.throws(() => conversationProjection({...snapshot(), human_results: {...resultInbox(), ...patch}}));
  for (const patch of [{branch_id: "foreign"}, {seen: 1}, {ordinal: 2}, {acceptance_contested: false},
    {scientific_agreement: "agreed"}, {scientific_verification: "proven"}, {restricted_or_missing_artifact_count: -1}])
    assert.throws(() => conversationProjection({...snapshot(), human_results: {...resultInbox(), arrivals: [{...resultInbox().arrivals[0], ...patch}]}}));
  assert.throws(() => conversationProjection({...snapshot(), human_results: {...resultInbox(), arrivals: [resultInbox().arrivals[0], resultInbox().arrivals[0]]}}));
});
