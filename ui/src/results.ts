import type { Evidence } from "./types.ts";

type ObjectValue = Record<string, unknown>;
export type ResultMetric = { name: string; value: number };
export type ArraySummary = {
  name: string;
  shape: number[];
  dtype: string;
  sha256: string;
};

export type EvaluationSummary = {
  kind: "evaluation";
  source: "acceptance-claim" | "contract" | "release-claim";
  executionId: string;
  modelId: string;
  checkerDigest: string;
  split: string | null;
  purpose: string | null;
  dataDigest: string | null;
  metrics: ResultMetric[];
  failures: string[] | null;
  limitations: string[];
  releaseScope: string | null;
  warnings: string[];
};

export type ArraysSummary = {
  kind: "arrays";
  arrays: ArraySummary[];
  split: string | null;
  purpose: string | null;
  warnings: string[];
};

export type EvidenceSummary = EvaluationSummary | ArraysSummary;

function object(value: unknown): value is ObjectValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function text(value: unknown): string | null {
  return nonempty(value) ? value : null;
}

function digest(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function stringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(nonempty);
}

function metricList(value: unknown): ResultMetric[] | null {
  if (!object(value)) return null;
  const entries = Object.entries(value);
  if (
    !entries.every(
      ([name, metric]) =>
        nonempty(name) && typeof metric === "number" && Number.isFinite(metric),
    )
  )
    return null;
  return entries.map(([name, metric]) => ({ name, value: metric as number }));
}

function artifact(value: unknown): value is ObjectValue & {
  sha256: string;
  visibility: string;
} {
  return (
    object(value) &&
    value.schema_version === 1 &&
    digest(value.sha256) &&
    typeof value.size_bytes === "number" &&
    Number.isSafeInteger(value.size_bytes) &&
    value.size_bytes >= 0 &&
    nonempty(value.media_type) &&
    typeof value.visibility === "string" &&
    [
      "evidence",
      "training",
      "development",
      "confirmation",
      "private_continuation",
      "model",
    ].includes(value.visibility)
  );
}

function contextWarnings(
  split: string | null,
  purpose: string | null,
): string[] {
  const warnings: string[] = [];
  if (purpose === "development" || split === "dev" || split === "development") {
    warnings.push("Development evidence does not establish confirmation.");
  }
  if (split === null)
    warnings.push("The split is not recorded in this evidence.");
  if (
    purpose === "confirmation" &&
    (split === "dev" || split === "development")
  ) {
    warnings.push(
      "The recorded purpose and split conflict; do not treat this as confirmation.",
    );
  }
  return warnings;
}

function evaluation(body: ObjectValue): EvaluationSummary | null {
  const accepted = body.kind === "accepted_evaluation_result";
  const released = body.kind === "released_confirmation_summary";
  if (body.kind !== undefined && !accepted && !released) return null;
  if (accepted && (!object(body.result) || body.schema_version !== 1))
    return null;
  const result = accepted ? (body.result as ObjectValue) : body;
  if (
    result.schema_version !== 1 ||
    !nonempty(result.execution_id) ||
    !nonempty(result.model_id) ||
    !digest(result.checker_digest) ||
    !stringList(result.limitations) ||
    result.limitations.length === 0
  )
    return null;
  const metrics = metricList(result.metrics);
  if (metrics === null) return null;
  if (
    !released &&
    (!artifact(result.data) ||
      !artifact(result.raw_outputs) ||
      !stringList(result.failures))
  ) {
    return null;
  }
  if (
    released &&
    (!digest(result.authorization_sha256) ||
      !digest(result.source_result_sha256) ||
      !nonempty(result.director))
  )
    return null;
  // Read only declared metadata. A release kind never supplies a missing split.
  const provenance =
    accepted && object(body.provenance) ? body.provenance : null;
  const split = text(provenance?.split) ?? text(result.split);
  const data = artifact(result.data) ? result.data : null;
  const purpose = data?.visibility ?? text(result.purpose);
  return {
    kind: "evaluation",
    source: accepted ? "acceptance-claim" : released ? "release-claim" : "contract",
    executionId: result.execution_id,
    modelId: result.model_id,
    checkerDigest: result.checker_digest,
    split,
    purpose,
    dataDigest: data?.sha256 ?? null,
    metrics,
    failures: stringList(result.failures) ? result.failures : null,
    limitations: result.limitations,
    releaseScope: released
      ? "Only the metric subset in this source-supplied release claim is displayed."
      : null,
    warnings: [
      ...(accepted ? ["This source claims catalog acceptance. Coordinator acceptance has not been verified by this viewer."] : []),
      ...(released ? ["This source claims a confirmation release. Release authorization has not been verified by this viewer."] : []),
      ...contextWarnings(split, purpose),
    ],
  };
}

function arraySummaries(value: unknown): ArraySummary[] | null {
  if (!object(value)) return null;
  const summaries: ArraySummary[] = [];
  for (const [name, entry] of Object.entries(value)) {
    if (
      !nonempty(name) ||
      !object(entry) ||
      !digest(entry.sha256) ||
      !nonempty(entry.dtype) ||
      !Array.isArray(entry.shape) ||
      !entry.shape.every(
        (dimension) =>
          typeof dimension === "number" &&
          Number.isSafeInteger(dimension) &&
          dimension >= 0,
      )
    )
      return null;
    summaries.push({
      name,
      shape: entry.shape as number[],
      dtype: entry.dtype,
      sha256: entry.sha256,
    });
  }
  return summaries.length > 0 ? summaries : null;
}

/** Interpret only already-authorized retained text; never resolve referenced artifacts. */
export function parseEvidenceSummary(
  evidence: Evidence,
): EvidenceSummary | null {
  if (evidence.read_only !== true) return null;
  let body: unknown;
  try {
    body = JSON.parse(evidence.text);
  } catch {
    return null;
  }
  if (!object(body)) return null;
  const result = evaluation(body);
  if (result) return result;
  // A malformed declared result must remain raw text rather than being reinterpreted.
  if ("kind" in body && body.kind !== "array_summary") return null;
  const arrays = arraySummaries(body.arrays) ?? arraySummaries(body);
  if (!arrays) return null;
  const split = text(body.split);
  const purpose = text(body.purpose);
  return {
    kind: "arrays",
    arrays,
    split,
    purpose,
    warnings: contextWarnings(split, purpose),
  };
}

/** Preserve the recorded number: no inferred percentages, score direction or rounding. */
export function metricValue(value: number): string {
  return Object.is(value, -0) ? "-0" : String(value);
}

export function arrayShape(shape: number[]): string {
  return shape.length ? shape.join(" × ") : "Scalar";
}
