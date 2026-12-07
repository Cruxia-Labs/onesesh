import assert from "node:assert/strict";
import test from "node:test";
import { comparisonRows, needsReconciliation, reconciliationLabel } from "./comparison.ts";
import { toReadModel } from "./model.ts";

test("comparison exposes changed and missing bindings without deriving scientific superiority", () => {
  const model = toReadModel({
    schema_version: 1,
    read_only: true,
    head: "synthetic",
    paused: true,
    questions: [],
    branches: [],
    models: [],
    records: [],
    budget: {},
    runs: [
      {
        id: "synthetic-a",
        status: "completed",
        needs_reconciliation: 0,
        model_id: "model-a",
        settled_spend_nano_usd: 1,
        spec: { method: "local", configuration: { alpha: 1, beta: 2 } },
      },
      {
        id: "synthetic-b",
        status: "uncertain",
        spec: { method: "local", configuration: { beta: 2, alpha: 1 } },
      },
    ],
  });
  const rows = comparisonRows(model.runs[0], model.runs[1]);
  assert.deepEqual(
    rows.find((row) => row.label === "Model"),
    { label: "Model", left: "model-a", right: "Not recorded", different: true },
  );
  assert.equal(rows.find((row) => row.label === "Status")?.different, true);
  assert.equal(
    rows.find((row) => row.label === "Spec: configuration")?.different,
    false,
  );
  assert.equal(
    rows.find((row) => row.label === "Settled spend")?.left,
    "$0.000000001",
  );
});

test("current reconciliation remains visible alongside the historical completed status", () => {
  const model = toReadModel({
    schema_version: 1, read_only: true, head: "synthetic", paused: true,
    questions: [], branches: [], models: [], records: [], budget: {},
    runs: [
      { id: "synthetic-clean", status: "completed", needs_reconciliation: 0 },
      { id: "synthetic-competing", status: "completed", needs_reconciliation: 1 },
    ],
  });
  const rows = comparisonRows(model.runs[0], model.runs[1]);
  assert.deepEqual(rows.find((row) => row.label === "Status"), { label: "Status", left: "completed", right: "completed", different: false });
  assert.deepEqual(rows.find((row) => row.label === "Current reconciliation"), {
    label: "Current reconciliation", left: "Not flagged", right: "Required; current outcome uncertain", different: true,
  });
  assert.equal(needsReconciliation({ needs_reconciliation: true }), true);
  assert.equal(reconciliationLabel({}), "Not recorded");
  assert.equal(reconciliationLabel({ needs_reconciliation: "0" }), "Not recorded");
});
