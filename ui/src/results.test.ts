import assert from "node:assert/strict";
import test from "node:test";
import { arrayShape, metricValue, parseEvidenceSummary } from "./results.ts";
import type { Evidence } from "./types.ts";

// Synthetic contracts only. No runtime IDs, artifacts or evaluation values.
const syntheticDigest = "d".repeat(64);
const syntheticRef = {
  schema_version: 1,
  sha256: syntheticDigest,
  size_bytes: 12,
  media_type: "application/x-npz",
  visibility: "development",
};
function syntheticResult() {
  return {
    schema_version: 1,
    execution_id: "synthetic-execution",
    model_id: "synthetic-model",
    checker_digest: syntheticDigest,
    data: syntheticRef,
    raw_outputs: syntheticRef,
    metrics: { synthetic_error: 0.0000000123456789, synthetic_count: 0 },
    failures: [],
    limitations: ["Synthetic test fixture; no scientific claim."],
  };
}
function evidence(body: unknown): Evidence {
  return {
    sha256: syntheticDigest,
    media_type: "application/json",
    text: JSON.stringify(body),
    size_bytes: 1,
    read_only: true,
    head: "synthetic-head",
  };
}

test("source-supplied acceptance claims expose metrics without proving catalog acceptance", () => {
  const parsed = parseEvidenceSummary(
    evidence({
      schema_version: 1,
      kind: "accepted_evaluation_result",
      result: syntheticResult(),
      provenance: { split: "dev" },
    }),
  );
  assert.ok(parsed?.kind === "evaluation");
  assert.equal(parsed.source, "acceptance-claim");
  assert.ok(parsed.warnings.some((warning) => warning.includes("Coordinator acceptance has not been verified")));
  assert.equal(parsed.split, "dev");
  assert.equal(parsed.purpose, "development");
  assert.deepEqual(parsed.metrics, [
    { name: "synthetic_error", value: 0.0000000123456789 },
    { name: "synthetic_count", value: 0 },
  ]);
  assert.deepEqual(parsed.limitations, syntheticResult().limitations);
  assert.ok(
    parsed.warnings.includes(
      "Development evidence does not establish confirmation.",
    ),
  );
});

test("bare EvaluationResult keeps missing split unknown and preserves recorded failures", () => {
  const parsed = parseEvidenceSummary(
    evidence({ ...syntheticResult(), failures: ["Synthetic failure"] }),
  );
  assert.ok(parsed?.kind === "evaluation");
  assert.equal(parsed.source, "contract");
  assert.equal(parsed.split, null);
  assert.deepEqual(parsed.failures, ["Synthetic failure"]);
  assert.ok(
    parsed.warnings.some((warning) => warning.includes("not recorded")),
  );
});

test("a released subset does not imply a known split or broader confirmation claim", () => {
  const parsed = parseEvidenceSummary(
    evidence({
      schema_version: 1,
      kind: "released_confirmation_summary",
      execution_id: "synthetic-execution",
      model_id: "synthetic-model",
      checker_digest: syntheticDigest,
      authorization_sha256: syntheticDigest,
      source_result_sha256: syntheticDigest,
      director: "Synthetic director",
      metrics: { synthetic_error: 0.25 },
      limitations: ["Synthetic release fixture."],
    }),
  );
  assert.ok(parsed?.kind === "evaluation");
  assert.equal(parsed.source, "release-claim");
  assert.ok(parsed.warnings.some((warning) => warning.includes("Release authorization has not been verified")));
  assert.equal(parsed.split, null);
  assert.equal(parsed.purpose, null);
  assert.equal(parsed.dataDigest, null);
  assert.equal(parsed.failures, null);
  assert.match(parsed.releaseScope ?? "", /Only the metric subset/);
});

test("unknown, incomplete and malformed evaluation text stays raw", () => {
  for (const body of [
    {},
    null,
    [],
    { metrics: { synthetic_error: 1 } },
    { ...syntheticResult(), schema_version: 2 },
    { ...syntheticResult(), kind: "unrecognized_result" },
    { ...syntheticResult(), metrics: { synthetic_error: "0.1" } },
    { ...syntheticResult(), metrics: { synthetic_error: null } },
    { ...syntheticResult(), limitations: [] },
    { ...syntheticResult(), failures: "none" },
    {
      ...syntheticResult(),
      data: { ...syntheticRef, visibility: "unrecognized" },
    },
    {
      ...syntheticResult(),
      raw_outputs: { ...syntheticRef, sha256: "not-a-digest" },
    },
    {
      schema_version: 2,
      kind: "accepted_evaluation_result",
      result: syntheticResult(),
    },
  ])
    assert.equal(parseEvidenceSummary(evidence(body)), null);
  assert.equal(
    parseEvidenceSummary({ ...evidence({}), text: "plain retained text" }),
    null,
  );
  assert.equal(
    parseEvidenceSummary({
      ...evidence(syntheticResult()),
      text: JSON.stringify(syntheticResult()).replace(
        /"synthetic_error":[^,}]+/,
        '"synthetic_error":1e999',
      ),
    }),
    null,
  );
});

test("array identity maps expose shapes and dtypes without loading bytes", () => {
  const parsed = parseEvidenceSummary(
    evidence({
      synthetic_array: {
        sha256: syntheticDigest,
        shape: [3, 2, 0],
        dtype: "float64",
      },
      synthetic_scalar: { sha256: syntheticDigest, shape: [], dtype: "int64" },
    }),
  );
  assert.ok(parsed?.kind === "arrays");
  assert.equal(parsed.split, null);
  assert.equal(parsed.purpose, null);
  assert.equal(arrayShape(parsed.arrays[0].shape), "3 × 2 × 0");
  assert.equal(arrayShape(parsed.arrays[1].shape), "Scalar");
});

test("array wrappers retain declared scope and malformed dimensions are not summarized", () => {
  const array = { sha256: syntheticDigest, shape: [2, 4], dtype: "float64" };
  const parsed = parseEvidenceSummary(
    evidence({
      kind: "array_summary",
      purpose: "development",
      split: "dev",
      arrays: { synthetic_array: array },
    }),
  );
  assert.ok(parsed?.kind === "arrays");
  assert.equal(parsed.purpose, "development");
  assert.equal(parsed.split, "dev");
  for (const shape of [[-1], [1.5], ["2"], [Number.MAX_SAFE_INTEGER + 1]]) {
    assert.equal(
      parseEvidenceSummary(evidence({ synthetic_array: { ...array, shape } })),
      null,
    );
  }
});

test("formatting retains zero, small numbers and full available numeric precision", () => {
  assert.equal(metricValue(0), "0");
  assert.equal(metricValue(-0), "-0");
  assert.equal(metricValue(0.0000000123456789), "1.23456789e-8");
  assert.equal(metricValue(0.1234567890123456), "0.1234567890123456");
});
