import assert from "node:assert/strict";
import test from "node:test";
import { toReadModel } from "./model.ts";
import { nodeKey, projectRelationships, relationshipsFor, RelationshipProjectionLimitError } from "./relationships.ts";
import type { RelationshipOptions, RelationshipProjection } from "./relationships.ts";
import type { Evidence, JsonObject, Snapshot } from "./types.ts";

// Synthetic metadata derived from contracts.py, Runtime.snapshot(),
// LocalExecutor.prepare(), and EvaluationCatalog._prepare(). No numerical model,
// canonical state, service, browser, or external artifact is opened by these tests.
const digest = "a".repeat(64), privateDigest = "b".repeat(64), resultDigest = "c".repeat(64);
const artifact = (sha256 = digest, visibility = "development", media_type = "application/json"): JsonObject =>
  ({ schema_version: 1, sha256, visibility, media_type, size_bytes: 12 });
function scientificRecord(id: string, kind: string, branch_id: string, dependencies: string[] = [], revises: string | null = null): JsonObject {
  return { id, schema_version: 1, kind, branch_id, statement: `Synthetic ${kind}.`, evidence: [], dependencies, revises,
    needs_reassessment: id === "hypothesis", created_at: 1 };
}
function run(id: string, operation: string): JsonObject {
  return { id, spec_id: `spec_${id}`, resource: "cpu", status: "completed", reservation_nano_usd: 0,
    original_reservation_nano_usd: 0, nominal_reservation_nano_usd: 0, known_cost_nano_usd: 0, settled_spend_nano_usd: 0,
    investigator_id: null, accepted_result_id: `outcome_${id}`, replication_of: null, needs_reconciliation: 0, created_at: 1,
    branch_id: "branch_child", question_id: null, model_id: null,
    spec: { backend: "tiny_revision_v1", operation, local_worker: "research_lab.backends.tiny_worker",
      request_sha256: privateDigest, worker_source_sha256: digest, source_sha256: { "backends/tiny_worker.py": digest },
      runtime_environment: { python: "synthetic" }, expected_runtime_digest: digest, timeout_seconds: 300,
      execution_boundary: "local_development", branch_id: "branch_child",
      input_model: { source: operation === "initialize" ? "parent_checkpoint" : "checkpoint", sha256: privateDigest,
        tensor_digest: digest, completed_updates: operation === "initialize" ? 2000 : 0, sampler_cursor: 0,
        binding: operation === "initialize" ? null : { intervention_id: "synthetic-intervention", plan_digest: digest } } },
    attempts: [{ id: `attempt_${id}`, execution_id: id, ordinal: 1, status: "completed", worker_id: "synthetic-worker",
      lease_expires_at: null, created_at: 1, reservation_nano_usd: 0, settled: 1 }],
    outcomes: [{ id: `outcome_${id}`, attempt_id: `attempt_${id}`, status: "completed", fingerprint: digest,
      accepted: true, anomaly: false, actual_cost_nano_usd: 0, created_at: 1, artifacts: [privateDigest], visible_artifacts: [],
      receipt: { executor: "local-development", pipeline_status: "completed", request_sha256: privateDigest, manifest_sha256: digest } }] };
}
function model(id: string, parents: string[], provenance: string[]): JsonObject {
  return { id, schema_version: 1, backend: "tiny_revision_v1", parents, tensor_digest: digest, runtime_digest: digest,
    trainable_scope: ["updater."], payload: artifact(privateDigest, "model", "application/x-pytorch"), backend_reference: null,
    provenance, verified_load_receipt: artifact(), created_at: 1, load_status: "verified" };
}
function fixture(): Snapshot {
  const observation = scientificRecord("observation", "observation", "branch_child", ["hypothesis"]);
  observation.evidence = [artifact(resultDigest)];
  return { schema_version: 1, read_only: true, head: "synthetic-head", paused: true, budget: {},
    questions: [{ id: "question", text: "Synthetic research question", created_at: 1 }],
    branches: [
      { id: "branch_root", question_id: "question", parent_branch_id: null, title: "Root", provider: null, created_at: 1,
        record_ids: ["hypothesis"], visible_evidence: [] },
      { id: "branch_child", question_id: "question", parent_branch_id: "branch_root", title: "Child", provider: null, created_at: 2,
        record_ids: ["hypothesis", "observation", "contradiction", "revision"], visible_evidence: [resultDigest] },
    ],
    models: [model("model_parent", [], ["catalog:tiny-parent-import-v1"]),
      model("model_child", ["model_parent"], ["catalog:checkpoint-adoption-v1", "execution:training", "attempt:attempt_training", "outcome:outcome_training"])],
    runs: [run("training", "initialize"), run("evaluation", "evaluate")],
    records: [scientificRecord("hypothesis", "hypothesis", "branch_root"), observation,
      scientificRecord("contradiction", "contradiction", "branch_child", ["hypothesis", "observation"]),
      scientificRecord("revision", "revision", "branch_child", ["observation"], "hypothesis")],
  };
}
function envelope(): JsonObject {
  return { schema_version: 1, kind: "accepted_evaluation_result",
    result: { schema_version: 1, execution_id: "evaluation", model_id: "model_child", data: artifact(),
      checker_digest: digest, raw_outputs: artifact(), metrics: { synthetic_error: 0 }, failures: [],
      limitations: ["Synthetic bounded fixture; no scientific claim.", "Independent checking is not established by this viewer."] },
    provenance: { attempt_id: "attempt_evaluation", outcome_id: "outcome_evaluation", request_sha256: privateDigest,
      manifest_sha256: digest, worker_report_sha256: digest, checker_id: "tiny_fp64_metrics_v1", checker_source_sha256: digest,
      worker_source_sha256: digest, source_bundle_digest: digest, runtime_environment_digest: digest, runtime_digest: digest, split: "dev" } };
}
function visible(body: unknown = envelope()): Evidence {
  const text = JSON.stringify(body);
  return { sha256: resultDigest, media_type: "application/json", text, size_bytes: new TextEncoder().encode(text).byteLength,
    read_only: true, head: "synthetic-head" };
}
function authorized(evidence: Evidence = visible()): RelationshipOptions {
  return { evidenceScope: [{ sha256: evidence.sha256, visibility: "development" }], evidence: [evidence] };
}
const ofKind = (projection: RelationshipProjection, kind: string) => projection.edges.filter((edge) => edge.kind === kind);

test("actual scientific-record/local-executor shapes connect through exact catalog and evidence paths", () => {
  const snapshot = fixture(), options = authorized(), before = JSON.stringify({ snapshot, options });
  assert.ok(snapshot.records.every((record) => !("run_id" in record) && !("model_id" in record)));
  assert.ok(snapshot.runs.every((item) => item.model_id === null && !("model_id" in (item.spec as JsonObject))));
  const projection = projectRelationships(snapshot, options);
  assert.equal(projection.head, snapshot.head);
  assert.deepEqual(projection.issues, []);
  const producer = ofKind(projection, "model_producer")[0];
  assert.equal(producer.from.id, "model_child"); assert.equal(producer.to.id, "training");
  assert.equal(producer.status, "resolved");
  assert.deepEqual(producer.provenance.binding, {
    executionId: "training", attemptId: "attempt_training", outcomeId: "outcome_training", status: "resolved",
    needsReconciliation: false, acceptedResultId: "outcome_training", outcomeAccepted: true, outcomeAnomaly: false,
    attemptSettled: true, currentConflict: false,
  });
  assert.deepEqual(ofKind(projection, "run_input_model").map((edge) => [edge.from.id, edge.to.id]), [["training", "model_parent"]]);
  assert.deepEqual(ofKind(projection, "evaluation_model").map((edge) => edge.to.id), ["model_child"]);
  assert.deepEqual(ofKind(projection, "evaluation_execution").map((edge) => edge.to.id), ["evaluation"]);
  assert.equal(ofKind(projection, "record_evidence")[0].to.id, resultDigest);
  assert.deepEqual(projectRelationships(toReadModel(snapshot), options), projection);
  assert.equal(JSON.stringify({ snapshot, options }), before, "projection must not mutate snapshot or evidence");
});

test("question/branch membership preserves original ownership and declared inherited links", () => {
  const projection = projectRelationships(fixture());
  const questionLinks = relationshipsFor(projection, { kind: "question", id: "question" }).outgoing;
  assert.deepEqual(questionLinks.map((edge) => edge.to.id), ["branch_child", "branch_root"]);
  const memberships = ofKind(projection, "branch_record").filter((edge) => edge.to.id === "hypothesis");
  assert.ok(memberships.some((edge) => edge.from.id === "branch_child" && edge.provenance.membership === "inherited"));
  assert.ok(memberships.some((edge) => edge.from.id === "branch_root" && edge.provenance.membership === "owned" && edge.provenance.field === "branch_id"));
  assert.deepEqual(ofKind(projection, "branch_parent").map((edge) => [edge.from.id, edge.to.id]), [["branch_child", "branch_root"]]);
});

test("dependencies, incoming contradictions and revisions stay exact declarations with reassessment preserved", () => {
  const projection = projectRelationships(fixture());
  const links = relationshipsFor(projection, { kind: "record", id: "hypothesis" });
  assert.deepEqual(links.incoming.filter((edge) => edge.kind === "record_dependency").map((edge) => edge.from.id), ["contradiction", "observation"]);
  assert.deepEqual(links.incoming.filter((edge) => edge.kind === "record_revision").map((edge) => edge.from.id), ["revision"]);
  const hypothesis = projection.nodes.find((node) => node.ref.id === "hypothesis")!;
  assert.equal(hypothesis.needsReassessment, true);
  assert.equal(projection.nodes.find((node) => node.ref.id === "contradiction")!.recordKind, "contradiction");
  assert.equal(projection.edges.some((edge) => String(edge.kind).includes("tests_hypothesis") || String(edge.kind).includes("disproves")), false);
});

test("no text, branch, top-level invented record fields, or shared model bytes infer scientific execution links", () => {
  const snapshot = fixture();
  snapshot.models.push(model("same_bytes_different_lineage", [], ["synthetic:unrelated"]));
  snapshot.records[0] = { ...snapshot.records[0], run_id: "training", model_id: "model_child", statement: "training model_child" };
  const projection = projectRelationships(snapshot);
  assert.equal(ofKind(projection, "model_producer").length, 1);
  assert.deepEqual(ofKind(projection, "run_input_model").map((edge) => edge.to.id), ["model_parent"]);
  assert.equal(projection.edges.some((edge) => edge.from.kind === "record" && ["run", "model"].includes(edge.to.kind)), false);
  assert.equal(projection.nodes.some((node) => node.ref.kind === "evidence" && node.ref.id === privateDigest), false);
});

test("missing and duplicate entity references remain unresolved, with no arbitrary first match", () => {
  const snapshot = fixture(); snapshot.records[1].dependencies = ["missing"];
  snapshot.models.push({ ...snapshot.models[0], provenance: ["other provenance"] });
  const projection = projectRelationships(snapshot);
  assert.equal(ofKind(projection, "record_dependency").find((edge) => edge.to.id === "missing")!.status, "missing");
  assert.equal(ofKind(projection, "model_parent")[0].status, "ambiguous");
  assert.equal(projection.nodes.find((node) => node.ref.id === "model_parent")!.selectable, false);
  assert.ok(projection.issues.some((issue) => issue.code === "duplicate_id"));
  assert.equal(projection.nodes.some((node) => node.ref.id === "missing"), false);
});

test("missing, duplicate and conflicting producer provenance never silently selects an execution", () => {
  for (const entries of [
    ["execution:training", "attempt:attempt_training"],
    ["execution:training", "execution:training", "attempt:attempt_training", "outcome:outcome_training"],
    ["execution:training", "execution:evaluation", "attempt:attempt_training", "outcome:outcome_training"],
    ["execution:", "attempt:attempt_training", "outcome:outcome_training"],
  ]) {
    const snapshot = fixture(); snapshot.models[1].provenance = ["catalog:checkpoint-adoption-v1", ...entries];
    const projection = projectRelationships(snapshot);
    assert.equal(ofKind(projection, "model_producer").length, 0);
    assert.ok(projection.issues.some((issue) => issue.code === "invalid_producer_provenance"));
  }
  const snapshot = fixture();
  snapshot.models[1].provenance = ["catalog:checkpoint-adoption-v1", "execution:training", "attempt:attempt_evaluation", "outcome:outcome_evaluation"];
  const projection = projectRelationships(snapshot);
  assert.equal(ofKind(projection, "model_producer")[0].status, "conflicting");
  assert.equal(ofKind(projection, "run_input_model").length, 0);
});

test("duplicate nested attempt/outcome IDs across runs invalidate an exact producer join", () => {
  for (const field of ["attempts", "outcomes"]) {
    const snapshot = fixture();
    (snapshot.runs[1][field] as JsonObject[]).push((snapshot.runs[0][field] as JsonObject[])[0]);
    const projection = projectRelationships(snapshot);
    assert.equal(ofKind(projection, "model_producer")[0].status, "ambiguous");
    assert.equal(ofKind(projection, "run_input_model").length, 0);
  }
});

test("inconsistent adopted output parent sets cannot imply a unique run input", () => {
  const snapshot = fixture();
  snapshot.models.push(model("other_parent", [], ["synthetic:other"]));
  snapshot.models.push({ ...snapshot.models[1], id: "other_output", parents: ["other_parent"] });
  const projection = projectRelationships(snapshot);
  assert.equal(ofKind(projection, "model_producer").length, 2);
  assert.equal(ofKind(projection, "run_input_model").length, 0);
  assert.ok(projection.issues.some((issue) => issue.code === "ambiguous_input_models"));
});

for (const fault of ["duplicate-output-id", "duplicate-attempt", "missing-outcome", "conflicting-execution", "mixed-provenance"] as const) {
  test(`malformed adopted output cannot disappear from aggregate input ambiguity: ${fault}`, () => {
    const snapshot = fixture(), provenance = [...snapshot.models[1].provenance as string[]];
    snapshot.models.push(model("other_parent", [], ["synthetic:other"]));
    if (fault === "duplicate-output-id") {
      snapshot.models.push(model("ambiguous_output", ["model_parent"], provenance), model("ambiguous_output", ["other_parent"], provenance));
    } else {
      const output = model("malformed_output", ["other_parent"], provenance);
      if (fault === "duplicate-attempt") (output.provenance as string[]).push("attempt:attempt_training");
      if (fault === "missing-outcome") output.provenance = provenance.filter((entry) => !entry.startsWith("outcome:"));
      if (fault === "conflicting-execution") (output.provenance as string[]).push("execution:evaluation");
      if (fault === "mixed-provenance") (output.provenance as (string | number)[]).push(1);
      snapshot.models.push(output);
    }
    const projection = projectRelationships(snapshot);
    assert.equal(ofKind(projection, "run_input_model").length, 0);
    assert.ok(projection.issues.some((issue) => issue.code === "ambiguous_input_models" && issue.source?.id === "training"));
    assert.ok(ofKind(projection, "model_producer").some((edge) => edge.from.id === "model_child" && edge.status === "resolved"));
    assert.equal(projection.nodes.find((node) => node.ref.id === "ambiguous_output")?.selectable ?? false, false);
    const reordered = structuredClone(snapshot); reordered.models.reverse();
    assert.deepEqual(projectRelationships(reordered), projection);
  });
}

test("ambiguous adoption taints each declared execution but preserves unrelated exact input derivations", () => {
  const snapshot = fixture(), provenance = [...snapshot.models[1].provenance as string[]];
  snapshot.runs.push(run("unrelated", "initialize"));
  snapshot.models.push(model("unrelated_output", ["model_parent"],
    ["catalog:checkpoint-adoption-v1", "execution:unrelated", "attempt:attempt_unrelated", "outcome:outcome_unrelated"]));
  snapshot.models.push(model("evaluation_output", ["model_parent"],
    ["catalog:checkpoint-adoption-v1", "execution:evaluation", "attempt:attempt_evaluation", "outcome:outcome_evaluation"]));
  snapshot.models.push(model("ambiguous_output", ["model_parent"], [...provenance, "execution:evaluation"]));
  const projection = projectRelationships(snapshot);
  assert.deepEqual(ofKind(projection, "run_input_model").map((edge) => edge.from.id), ["unrelated"]);
  assert.deepEqual(projection.issues.filter((issue) => issue.code === "ambiguous_input_models").map((issue) => issue.source?.id).sort(),
    ["evaluation", "training"]);
});

test("later competing outcomes preserve historical adoption and expose current reconciliation conflict", () => {
  const snapshot = fixture(); snapshot.runs[0].needs_reconciliation = 1;
  (snapshot.runs[0].outcomes as JsonObject[]).push({ ...(snapshot.runs[0].outcomes as JsonObject[])[0], id: "late_outcome", accepted: false, anomaly: true });
  const projection = projectRelationships(snapshot), producer = ofKind(projection, "model_producer")[0];
  assert.equal(producer.status, "resolved");
  assert.equal(producer.provenance.binding!.needsReconciliation, true);
  assert.equal(producer.provenance.binding!.currentConflict, true);
  assert.ok(projection.issues.some((issue) => issue.code === "current_execution_conflict"));
});

test("valid visible JSON preserves evaluation limitations and never verifies source acceptance", () => {
  const projection = projectRelationships(fixture(), authorized());
  const evaluation = projection.nodes.find((node) => node.ref.id === resultDigest)!.evaluation!;
  assert.equal(evaluation.coordinatorAcceptance, "unverified");
  assert.equal(evaluation.source, "acceptance-claim");
  assert.equal(evaluation.limitations.length, 2);
  assert.ok(evaluation.warnings.some((message) => message.includes("Coordinator acceptance has not been verified")));
  assert.ok(ofKind(projection, "evaluation_model").every((edge) => edge.provenance.coordinatorAcceptance === "unverified"));
  const body = envelope(); (body.provenance as JsonObject).attempt_id = "attempt_training";
  const conflicting = projectRelationships(fixture(), authorized(visible(body)));
  assert.equal(ofKind(conflicting, "evaluation_execution")[0].status, "conflicting");
  assert.equal(conflicting.nodes.find((node) => node.ref.id === resultDigest)!.evaluation!.coordinatorAcceptance, "unverified");
});

test("evidence must be scoped, unique, visible, complete, JSON and bound to the exact snapshot head", () => {
  const e = visible();
  const cases: RelationshipOptions[] = [
    { evidence: [e] },
    { ...authorized(), evidence: [{ ...e, head: "stale-head" }] },
    { ...authorized(), evidence: [{ ...e, size_bytes: 1 }] },
    { ...authorized(), evidence: [{ ...e, media_type: "application/octet-stream" }] },
    { ...authorized(), evidence: [e, e] },
    { ...authorized(), evidenceScope: [{ sha256: resultDigest, visibility: "development" }, { sha256: resultDigest, visibility: "evidence" }] },
    { ...authorized(), evidenceScope: [{ sha256: resultDigest, visibility: "model" }] } as unknown as RelationshipOptions,
  ];
  for (const options of cases) {
    const projection = projectRelationships(fixture(), options);
    assert.equal(ofKind(projection, "evaluation_model").length, 0);
    assert.ok(projection.issues.length > 0);
  }
  const missing = projectRelationships(fixture(), { evidenceScope: authorized().evidenceScope });
  assert.ok(missing.issues.some((issue) => issue.code === "evidence_unavailable"));
});

test("strict envelope rejects incomplete provenance, unknown fields, malformed metrics, duplicate JSON keys and confirmation bodies", () => {
  const bodies: JsonObject[] = [];
  for (const change of [
    (body: JsonObject) => { delete (body.provenance as JsonObject).attempt_id; },
    (body: JsonObject) => { (body.provenance as JsonObject).request_sha256 = "not-a-hash"; },
    (body: JsonObject) => { (body.result as JsonObject).metrics = { synthetic_error: "0" }; },
    (body: JsonObject) => { (body.result as JsonObject).limitations = []; },
    (body: JsonObject) => { body.extra = true; },
    (body: JsonObject) => { (body.result as JsonObject).data = artifact(digest, "confirmation"); },
    (body: JsonObject) => { (body.result as JsonObject).raw_outputs = artifact(digest, "private_continuation"); },
  ]) { const body = envelope(); change(body); bodies.push(body); }
  for (const body of bodies) assert.equal(ofKind(projectRelationships(fixture(), authorized(visible(body))), "evaluation_model").length, 0);
  const duplicate = visible(); duplicate.text = duplicate.text.replace('"model_id":"model_child"', '"model_id":"model_parent","model_id":"model_child"');
  duplicate.size_bytes = new TextEncoder().encode(duplicate.text).byteLength;
  assert.ok(projectRelationships(fixture(), authorized(duplicate)).issues.some((issue) => issue.code === "invalid_evaluation"));
});

test("evaluation request and manifest conflicts remain explicit even when execution IDs match", () => {
  for (const field of ["request_sha256", "manifest_sha256"]) {
    const body = envelope(); (body.provenance as JsonObject)[field] = "f".repeat(64);
    const projection = projectRelationships(fixture(), authorized(visible(body)));
    assert.equal(ofKind(projection, "evaluation_execution")[0].status, "conflicting");
    assert.ok(projection.issues.some((issue) => issue.code === "evaluation_provenance_conflict"));
  }
});

test("duplicate evidence declarations and incomplete record ownership are flagged without duplicate links", () => {
  const snapshot = fixture();
  snapshot.records[1].evidence = [artifact(resultDigest), artifact(resultDigest)];
  delete snapshot.records[0].branch_id;
  const projection = projectRelationships(snapshot);
  assert.equal(ofKind(projection, "record_evidence").length, 1);
  assert.ok(projection.issues.some((issue) => issue.code === "duplicate_reference"));
  assert.ok(ofKind(projection, "branch_record").filter((edge) => edge.to.id === "hypothesis").every((edge) => edge.status === "missing"));
});

test("restricted scientific evidence and arbitrary byte hashes never become evidence nodes", () => {
  for (const visibility of ["private_continuation", "model", "training", "confirmation"]) {
    const snapshot = fixture(); snapshot.records[1].evidence = [artifact(privateDigest, visibility)];
    const projection = projectRelationships(snapshot);
    assert.equal(projection.nodes.some((node) => node.ref.kind === "evidence"), false);
    assert.ok(projection.issues.some((issue) => issue.code === "invalid_evidence_reference"));
  }
});

test("cycles are bounded, exact links remain available and reverse indexes are deterministic", () => {
  const snapshot = fixture(); snapshot.branches[0].parent_branch_id = "branch_child";
  snapshot.records[0].dependencies = ["observation"];
  snapshot.models[0].parents = ["model_child"];
  const projection = projectRelationships(snapshot);
  assert.equal(projection.issues.filter((issue) => issue.code === "declared_cycle").length, 3);
  assert.deepEqual(projectRelationships(snapshot), projection);
  for (const edge of projection.edges) {
    assert.ok(projection.outgoing[nodeKey(edge.from)].includes(edge));
    assert.ok(projection.incoming[nodeKey(edge.to)].includes(edge));
  }
  const reordered = structuredClone(snapshot);
  for (const key of ["questions", "branches", "models", "runs", "records"] as const) reordered[key].reverse();
  assert.deepEqual(projectRelationships(reordered), projection);
});

test("limits refuse complete projections explicitly and never silently prune output", () => {
  assert.throws(() => projectRelationships(fixture(), { limits: { entities: 2 } }), RelationshipProjectionLimitError);
  assert.throws(() => projectRelationships(fixture(), { limits: { edges: 2 } }), RelationshipProjectionLimitError);
  assert.throws(() => projectRelationships(fixture(), { limits: { depth: 1 } }), RelationshipProjectionLimitError);
  assert.throws(() => projectRelationships(fixture(), { limits: { values: 3 } }), RelationshipProjectionLimitError);
  assert.throws(() => projectRelationships(fixture(), { limits: { entities: 5001 } }), RelationshipProjectionLimitError);
  assert.throws(() => projectRelationships(fixture(), { ...authorized(), limits: { evidenceBytes: 10 } }), RelationshipProjectionLimitError);
  const snapshot = fixture(); (snapshot.budget as Record<string, unknown>).cycle = snapshot.budget;
  assert.throws(() => projectRelationships(snapshot), /Cyclic input object/);
});

test("identifier bounds refuse edge-string amplification before relationship construction", () => {
  const snapshot = fixture(), longId = "record_" + "x".repeat(8192);
  const targets = Array.from({ length: 32 }, (_, i) => `target_${i}`);
  snapshot.records = [scientificRecord(longId, "hypothesis", "branch_root", targets),
    ...targets.map((id) => scientificRecord(id, "hypothesis", "branch_root"))];
  snapshot.branches = [];
  assert.throws(() => projectRelationships(snapshot), RelationshipProjectionLimitError);
  assert.throws(() => nodeKey({ kind: "record", id: longId }), RelationshipProjectionLimitError);
});

test("identifier bounds cover missing references, producer tuples, nested IDs and supplied evaluation IDs", () => {
  const longId = "x".repeat(257);
  for (const change of [
    (snapshot: Snapshot) => { snapshot.records[0].dependencies = [longId]; },
    (snapshot: Snapshot) => { snapshot.records[0].revises = longId; },
    (snapshot: Snapshot) => { snapshot.branches[0].question_id = longId; },
    (snapshot: Snapshot) => { snapshot.models[1].parents = [longId]; },
    (snapshot: Snapshot) => { (snapshot.models[1].provenance as string[])[1] = `execution:${longId}`; },
    (snapshot: Snapshot) => { (snapshot.models[1].provenance as string[])[2] = `attempt:${longId}`; },
    (snapshot: Snapshot) => { (snapshot.runs[0].attempts as JsonObject[])[0].id = longId; },
    (snapshot: Snapshot) => { (snapshot.runs[0].outcomes as JsonObject[])[0].id = longId; },
  ]) {
    const snapshot = fixture(); change(snapshot);
    assert.throws(() => projectRelationships(snapshot), RelationshipProjectionLimitError);
  }
  for (const field of ["model_id", "execution_id"]) {
    const body = envelope(); (body.result as JsonObject)[field] = longId;
    assert.throws(() => projectRelationships(fixture(), authorized(visible(body))), RelationshipProjectionLimitError);
  }
  assert.throws(() => projectRelationships(fixture(), { limits: { identifierCharacters: 4 } }), RelationshipProjectionLimitError);
  assert.throws(() => projectRelationships(fixture(), { limits: { identifierCharacters: 257 } }), RelationshipProjectionLimitError);
  const allowed = fixture(); allowed.records[0].dependencies = ["x".repeat(256)];
  assert.equal(ofKind(projectRelationships(allowed), "record_dependency").find((edge) => edge.to.id.length === 256)!.status, "missing");
});
