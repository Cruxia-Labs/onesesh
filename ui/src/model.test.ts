import assert from "node:assert/strict";
import test from "node:test";
import {
  branchDepth,
  budgetAmount,
  evidenceDigests,
  filterRuns,
  isLinked,
  linkedEvidence,
  parseSnapshot,
  selectedEntity,
  toReadModel,
} from "./model.ts";
import type { Snapshot } from "./types.ts";

const digest = "a".repeat(64);
const empty: Snapshot = {
  schema_version: 1,
  read_only: true,
  head: "head-1",
  paused: true,
  questions: [],
  branches: [],
  models: [],
  runs: [],
  records: [],
  budget: {},
};

function fixture(): Snapshot {
  return {
    ...empty,
    questions: [
      { id: "q1", text: "Does the intervention improve retention?" },
      { id: "q2", text: "A separate question" },
    ],
    branches: [
      { id: "b1", question_id: "q1", title: "Baseline" },
      {
        id: "b2",
        question_id: "q1",
        parent_branch_id: "b1",
        title: "Intervention",
      },
      { id: "b3", question_id: "q2" },
    ],
    models: [
      { id: "m1", parents: [] },
      { id: "m2", parents: ["m1"] },
    ],
    runs: [
      { id: "r1", branch_id: "b1", model_id: "m1", status: "accepted" },
      { id: "r2", branch_id: "b2", model_id: "m2", status: "uncertain" },
      { id: "r3", branch_id: "b3", model_id: "m1", status: "failed" },
      { id: "r4", status: "queued" },
    ],
    records: [
      {
        id: "s1",
        kind: "observation",
        run_id: "r2",
        branch_id: "b2",
        statement: "Retained observation",
        evidence: [{ sha256: digest }],
      },
      { id: "s2", branch_id: "b3", statement: "Independent" },
    ],
  };
}

test("an empty valid snapshot remains empty with no synthetic experiments", () => {
  const model = toReadModel(parseSnapshot(empty));
  assert.deepEqual(model.runs, []);
  assert.deepEqual(model.branches, []);
  assert.deepEqual(model.models, []);
  assert.deepEqual(model.records, []);
  assert.equal(selectedEntity(model, { kind: "run", id: "missing" }), null);
  assert.deepEqual(linkedEvidence(model, null), []);
});

test("schema, read-only marker and required collections fail closed", () => {
  for (const value of [
    null,
    {},
    { ...empty, schema_version: 2 },
    { ...empty, read_only: false },
    { ...empty, runs: null },
    { ...empty, records: ["bad"] },
    { ...empty, head: {} },
    { ...empty, budget: [] },
    { ...empty, budget: { amount: Infinity } },
  ]) {
    assert.throws(() => parseSnapshot(value));
  }
});

test("linked selection traces explicit branch, model and evidence records", () => {
  const model = toReadModel(fixture());
  const selected = selectedEntity(model, { kind: "run", id: "r2" });
  assert.ok(selected);
  assert.equal(isLinked(model.branches[1], selected, model), true);
  assert.equal(isLinked(model.models[1], selected, model), true);
  assert.equal(isLinked(model.questions[0], selected, model), true);
  assert.equal(isLinked(model.records[0], selected, model), true);
  assert.equal(isLinked(model.runs[0], selected, model), false);
  assert.equal(isLinked(model.records[1], selected, model), false);
  assert.deepEqual(linkedEvidence(model, selected), [digest]);
});

test("branch and model selections mark their declared runs, no unrelated run", () => {
  const model = toReadModel(fixture());
  assert.equal(isLinked(model.runs[1], model.branches[1], model), true);
  assert.equal(isLinked(model.runs[0], model.branches[1], model), false);
  assert.equal(isLinked(model.runs[2], model.models[0], model), true);
  assert.equal(isLinked(model.runs[3], model.models[0], model), false);
  assert.equal(model.runs[3].branchId, null);
  assert.equal(model.runs[3].modelId, null);
});

test("question filters use declared branch ancestry and preserve failure states", () => {
  const model = toReadModel(fixture());
  assert.equal(
    model.questions[0].label,
    "Does the intervention improve retention?",
  );
  assert.deepEqual(
    filterRuns(model, "q1", "").map((item) => item.id),
    ["r1", "r2"],
  );
  assert.deepEqual(
    filterRuns(model, "q1", "uncertain").map((item) => item.id),
    ["r2"],
  );
  assert.deepEqual(
    filterRuns(model, "", "failed").map((item) => item.id),
    ["r3"],
  );
  assert.deepEqual(filterRuns(model, "q1", "no match"), []);
});

test("evidence references exclude arbitrary and checkpoint digests", () => {
  assert.deepEqual(
    evidenceDigests({
      sha256: digest,
      checkpoint_sha256: digest,
      artifacts: [digest],
      outcomes: [{ artifacts: [digest] }],
    }),
    [],
  );
  assert.deepEqual(
    evidenceDigests({
      evidence: [{ sha256: digest }, { sha256: "bad" }],
      evidence_sha256: digest,
    }),
    [digest],
  );
  assert.deepEqual(
    evidenceDigests({
      outcomes: [{ artifacts: ["b".repeat(64)], visible_artifacts: [digest] }],
    }),
    [digest],
  );
});

test("explicit inherited record membership and lineage remain navigable", () => {
  const snapshot = fixture();
  snapshot.branches[2].record_ids = ["s1"];
  const model = toReadModel(snapshot);
  assert.equal(isLinked(model.records[0], model.branches[2], model), true);
  assert.equal(isLinked(model.models[0], model.models[1], model), true);
  assert.equal(isLinked(model.branches[0], model.models[0], model), true);
  assert.equal(isLinked(model.models[1], model.questions[0], model), true);
  assert.equal(isLinked(model.branches[0], model.branches[1], model), true);
});

test("cyclic or missing branch ancestry does not hang the inspector", () => {
  const model = toReadModel({
    ...empty,
    branches: [
      { id: "a", parent_branch_id: "b" },
      { id: "b", parent_branch_id: "a" },
      { id: "c", parent_branch_id: "missing" },
    ],
  });
  assert.equal(branchDepth(model.branches[0], model.branches), 1);
  assert.equal(branchDepth(model.branches[2], model.branches), 0);
});

test("nano-dollar amounts preserve exact fractions or disclose unsupported precision", () => {
  assert.equal(budgetAmount(1), "$0.000000001");
  assert.equal(budgetAmount(1_230_000_000), "$1.23");
  assert.equal(budgetAmount(Number.MAX_SAFE_INTEGER), "$9,007,199.254740991");
  assert.equal(
    budgetAmount(Number.MAX_SAFE_INTEGER + 1),
    "Outside precise display range",
  );
  assert.equal(budgetAmount(null), "Not recorded");
});
