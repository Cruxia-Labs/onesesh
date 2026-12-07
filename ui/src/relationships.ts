import { parseEvidenceSummary } from "./results.ts";
import type { EvaluationSummary } from "./results.ts";
import type { EntityKind, Evidence, JsonObject, ReadModel, Snapshot } from "./types.ts";

export type NodeRef = { kind: EntityKind | "evidence"; id: string };
export type RelationshipKind =
  | "question_branch" | "branch_parent" | "branch_record" | "run_branch"
  | "model_parent" | "model_producer" | "run_input_model"
  | "record_dependency" | "record_revision" | "record_evidence"
  | "evaluation_model" | "evaluation_execution";
export type RelationshipStatus = "resolved" | "missing" | "ambiguous" | "conflicting";
export type RelationshipIssue = {
  code: string;
  source: NodeRef | null;
  field: string;
  message: string;
};
export type ExecutionBinding = {
  executionId: string;
  attemptId: string;
  outcomeId: string;
  status: RelationshipStatus;
  needsReconciliation: boolean | null;
  acceptedResultId: string | null;
  outcomeAccepted: boolean | null;
  outcomeAnomaly: boolean | null;
  attemptSettled: boolean | null;
  currentConflict: boolean;
};
export type Relationship = {
  id: string;
  kind: RelationshipKind;
  from: NodeRef;
  to: NodeRef;
  status: RelationshipStatus;
  provenance: {
    source: NodeRef;
    field: string;
    membership?: "owned" | "inherited" | "unresolved";
    binding?: ExecutionBinding;
    viaModels?: NodeRef[];
    coordinatorAcceptance?: "unverified";
  };
};
export type RelationshipNode = {
  ref: NodeRef;
  label: string;
  selectable: boolean;
  occurrences: number;
  recordKind?: string;
  needsReassessment?: boolean | null;
  evaluation?: EvaluationSummary & { coordinatorAcceptance: "unverified" };
};
export type RelationshipProjection = {
  head: Snapshot["head"];
  nodes: RelationshipNode[];
  edges: Relationship[];
  issues: RelationshipIssue[];
  outgoing: Record<string, Relationship[]>;
  incoming: Record<string, Relationship[]>;
  limitations: readonly string[];
};

const DEFAULT_LIMITS = {
  entities: 5000, edges: 20000, values: 100000, depth: 64,
  identifierCharacters: 256,
  snapshotCharacters: 4 * 1024 * 1024, evidenceCount: 64,
  evidenceBytes: 4 * 1024 * 1024, totalEvidenceBytes: 8 * 1024 * 1024,
} as const;
export type ProjectionLimits = { [K in keyof typeof DEFAULT_LIMITS]: number };
export type RelationshipOptions = {
  // The caller must have authorized these exact references through the visible
  // evidence boundary. Neither a SHA nor a JSON envelope grants authorization.
  evidenceScope?: readonly { sha256: string; visibility: "evidence" | "development" }[];
  evidence?: readonly Evidence[];
  // Callers may lower limits. Exceeding any bound refuses the entire projection.
  limits?: Partial<ProjectionLimits>;
};
export class RelationshipProjectionLimitError extends Error {}

const object = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const nonempty = (value: unknown): value is string => typeof value === "string" && value.trim().length > 0;
const sha = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const flag = (value: unknown): boolean | null =>
  value === true || value === 1 ? true : value === false || value === 0 ? false : null;
function boundedIdentifier(id: string, limit: number = DEFAULT_LIMITS.identifierCharacters): string {
  if (id.length > limit) throw new RelationshipProjectionLimitError("Projection identifier bound exceeded; no partial graph returned.");
  return id;
}
export const nodeKey = (ref: NodeRef): string => JSON.stringify([ref.kind, boundedIdentifier(ref.id)]);
const ref = (kind: NodeRef["kind"], id: string): NodeRef => ({ kind, id: boundedIdentifier(id) });
const refFromKey = (key: string): NodeRef => { const [kind, id]: [NodeRef["kind"], string] = JSON.parse(key); return ref(kind, id); };
const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;

function boundedJson(value: unknown, limits: ProjectionLimits, characters = limits.snapshotCharacters): void {
  let count = 0, chars = 0;
  const ancestors = new Set<object>();
  const stack: { value: unknown; depth: number; exit?: boolean }[] = [{ value, depth: 0 }];
  while (stack.length) {
    const item = stack.pop()!;
    if (item.exit) { ancestors.delete(item.value as object); continue; }
    if (++count > limits.values || item.depth > limits.depth)
      throw new RelationshipProjectionLimitError("Projection JSON exceeds value/depth bounds; no partial graph returned.");
    if (typeof item.value === "string") chars += item.value.length;
    else if (typeof item.value === "number" && !Number.isFinite(item.value)) throw new Error("Non-finite snapshot value.");
    else if (item.value !== null && typeof item.value === "object") {
      if (ancestors.has(item.value)) throw new Error("Cyclic input object is not JSON.");
      ancestors.add(item.value);
      stack.push({ ...item, exit: true });
      const entries = Object.entries(item.value);
      if (entries.length + count > limits.values) throw new RelationshipProjectionLimitError("Projection JSON exceeds value bounds.");
      for (const [key, child] of entries) {
        chars += key.length;
        stack.push({ value: child, depth: item.depth + 1 });
      }
    } else if (item.value !== null && typeof item.value !== "boolean" && typeof item.value !== "number") {
      throw new Error("Projection input must contain JSON values only.");
    }
    if (chars > characters) throw new RelationshipProjectionLimitError("Projection JSON exceeds character bounds.");
  }
}

// JSON.parse alone silently accepts duplicate keys. Detect them before using
// envelope identifiers, including differently escaped spellings of the same key.
function strictJson(text: string): unknown {
  const parsed: unknown = JSON.parse(text);
  const stack: ({ keys: Set<string>; expectingKey: boolean } | null)[] = [];
  for (const token of text.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\],:]/g)) {
    const value = token[0], frame = stack[stack.length - 1];
    if (value === "{") stack.push({ keys: new Set(), expectingKey: true });
    else if (value === "[") stack.push(null);
    else if (value === "}" || value === "]") stack.pop();
    else if (value === "," && frame) frame.expectingKey = true;
    else if (value.startsWith('"') && frame?.expectingKey) {
      const key: string = JSON.parse(value);
      if (frame.keys.has(key)) throw new Error("Duplicate JSON key.");
      frame.keys.add(key); frame.expectingKey = false;
    }
  }
  return parsed;
}

const exactKeys = (value: JsonObject, keys: string[]) =>
  Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
function artifact(value: unknown): value is JsonObject {
  return object(value) && exactKeys(value, ["schema_version", "sha256", "size_bytes", "media_type", "visibility"])
    && value.schema_version === 1 && sha(value.sha256) && nonempty(value.media_type)
    && typeof value.size_bytes === "number" && Number.isSafeInteger(value.size_bytes) && value.size_bytes >= 0
    && ["evidence", "development", "confirmation", "training", "model", "private_continuation"].includes(String(value.visibility));
}
function acceptedEnvelope(value: unknown): value is JsonObject & { result: JsonObject; provenance: JsonObject } {
  if (!object(value) || !exactKeys(value, ["schema_version", "kind", "result", "provenance"])
    || value.schema_version !== 1 || value.kind !== "accepted_evaluation_result"
    || !object(value.result) || !object(value.provenance)) return false;
  const p = value.provenance, r = value.result;
  const hashes = ["request_sha256", "manifest_sha256", "worker_report_sha256", "checker_source_sha256",
    "worker_source_sha256", "source_bundle_digest", "runtime_environment_digest", "runtime_digest"];
  return exactKeys(p, ["attempt_id", "outcome_id", "checker_id", "split", ...hashes])
    && [p.attempt_id, p.outcome_id, p.checker_id, p.split].every(nonempty) && hashes.every((key) => sha(p[key]))
    && exactKeys(r, ["schema_version", "execution_id", "model_id", "data", "checker_digest", "raw_outputs", "metrics", "failures", "limitations"])
    && artifact(r.data) && artifact(r.raw_outputs);
}

/** Pure metadata projection. It performs no reads, fetches, mutation or acceptance verification. */
export function projectRelationships(input: Snapshot | ReadModel, options: RelationshipOptions = {}): RelationshipProjection {
  const limits: ProjectionLimits = { ...DEFAULT_LIMITS, ...options.limits };
  for (const key of Object.keys(DEFAULT_LIMITS) as (keyof ProjectionLimits)[])
    if (!Number.isSafeInteger(limits[key]) || limits[key] < 1 || limits[key] > DEFAULT_LIMITS[key])
      throw new RelationshipProjectionLimitError(`Invalid or increased projection limit: ${key}.`);
  const identifier = (id: string) => boundedIdentifier(id, limits.identifierCharacters);
  const ref = (kind: NodeRef["kind"], id: string): NodeRef => ({ kind, id: identifier(id) });
  const snapshot = "snapshot" in input ? input.snapshot : input;
  boundedJson(snapshot, limits);
  if (snapshot.schema_version !== 1 || snapshot.read_only !== true)
    throw new Error("Projection requires a read-only schema 1 snapshot.");
  const nodes = new Map<string, RelationshipNode>(), rows = new Map<string, JsonObject[]>();
  const edges: Relationship[] = [], issues: RelationshipIssue[] = [];
  const edgeIndex = new Map<string, Relationship>();
  const issue = (code: string, source: NodeRef | null, field: string, message: string) => {
    if (issues.length >= limits.edges) throw new RelationshipProjectionLimitError("Projection issue bound exceeded.");
    issues.push({ code, source, field, message });
  };
  const groups = [["question", snapshot.questions], ["branch", snapshot.branches], ["model", snapshot.models],
    ["run", snapshot.runs], ["record", snapshot.records]] as const;
  if (groups.reduce((n, [, values]) => n + values.length, 0) > limits.entities)
    throw new RelationshipProjectionLimitError("Projection entity bound exceeded.");
  for (const [kind, values] of groups) for (const raw of values) {
    if (!nonempty(raw.id)) { issue("missing_id", null, `${kind}.id`, "Entity has no exact runtime snapshot ID."); continue; }
    const key = nodeKey(ref(kind, raw.id));
    rows.set(key, [...(rows.get(key) ?? []), raw]);
  }
  for (const [key, matches] of rows) {
    const nodeRef = refFromKey(key), unique = matches.length === 1;
    const raw = unique ? matches[0] : null;
    nodes.set(key, { ref: nodeRef, label: raw ? String(raw.statement ?? raw.title ?? raw.text ?? nodeRef.id) : "Duplicate identifier",
      selectable: unique, occurrences: matches.length,
      ...(raw && nodeRef.kind === "record" ? { recordKind: String(raw.kind), needsReassessment: flag(raw.needs_reassessment) } : {}) });
    if (!unique) issue("duplicate_id", nodeRef, "id", "Multiple snapshot entities share this identifier; no first match selected.");
  }
  const unique = (r: NodeRef) => { const found = rows.get(nodeKey(r)); return found?.length === 1 ? found[0] : null; };
  const status = (r: NodeRef): RelationshipStatus => {
    const node = nodes.get(nodeKey(r)); return !node ? "missing" : node.occurrences > 1 ? "ambiguous" : "resolved";
  };
  const add = (kind: RelationshipKind, from: NodeRef, to: NodeRef, provenance: Relationship["provenance"], override?: RelationshipStatus) => {
    if (edges.length >= limits.edges) throw new RelationshipProjectionLimitError("Projection edge bound exceeded.");
    const statuses = [status(from), status(to), override];
    const state = (["ambiguous", "missing", "conflicting", "resolved"] as const).find((s) => statuses.includes(s))!;
    const edge: Relationship = { id: JSON.stringify([kind, from.kind, from.id, to.kind, to.id, provenance.field]),
      kind, from, to, status: state, provenance };
    const duplicate = edgeIndex.get(edge.id);
    if (duplicate) {
      issue("duplicate_reference", provenance.source, provenance.field, "Repeated declared relationship is shown once.");
      return duplicate;
    }
    edges.push(edge);
    edgeIndex.set(edge.id, edge);
    if (state !== "resolved") issue(`${state}_relationship`, provenance.source, provenance.field, `${kind} has ${state} provenance.`);
    return edge;
  };
  const strings = (raw: JsonObject, key: string, source: NodeRef): string[] => {
    const value = raw[key];
    if (!Array.isArray(value) || !value.every(nonempty)) {
      issue("invalid_field", source, key, "Expected a declared list of nonempty identifiers."); return [];
    }
    if (new Set(value).size !== value.length) issue("duplicate_reference", source, key, "Repeated declared references are shown once.");
    return [...new Set(value)].sort(compare);
  };
  const requiredLink = (raw: JsonObject, field: string, source: NodeRef, targetKind: NodeRef["kind"], kind: RelationshipKind, reverse = false) => {
    if (!nonempty(raw[field])) { issue("missing_reference", source, field, "Required relationship identifier is absent."); return; }
    const target = ref(targetKind, raw[field]);
    add(kind, reverse ? target : source, reverse ? source : target, { source, field });
  };

  // IDs are indexed across all runs, so a duplicate elsewhere cannot be hidden
  // by searching only the purported execution's nested list.
  const attempts = new Map<string, { run: NodeRef; raw: JsonObject }[]>();
  const outcomes = new Map<string, { run: NodeRef; raw: JsonObject }[]>();
  for (const run of snapshot.runs) for (const [field, index] of [["attempts", attempts], ["outcomes", outcomes]] as const) {
    if (!Array.isArray(run[field])) continue;
    for (const item of run[field]) if (object(item) && nonempty(item.id))
      index.set(identifier(item.id), [...(index.get(item.id) ?? []), { run: ref("run", String(run.id)), raw: item }]);
  }
  const bind = (executionId: string, attemptId: string, outcomeId: string, source: NodeRef, field: string): ExecutionBinding => {
    identifier(attemptId); identifier(outcomeId);
    const runRef = ref("run", executionId), run = unique(runRef), a = attempts.get(attemptId) ?? [], o = outcomes.get(outcomeId) ?? [];
    let state: RelationshipStatus = status(runRef);
    if (a.length > 1 || o.length > 1) state = "ambiguous";
    else if (state === "resolved" && (!a.length || !o.length)) state = "missing";
    const attempt = a.length === 1 ? a[0] : null, outcome = o.length === 1 ? o[0] : null;
    if (state === "resolved" && (attempt!.run.id !== executionId || attempt!.raw.execution_id !== executionId
      || outcome!.run.id !== executionId || outcome!.raw.attempt_id !== attemptId)) state = "conflicting";
    if (state !== "resolved") issue("invalid_execution_binding", source, field, `Exact execution/attempt/outcome join is ${state}.`);
    const result: ExecutionBinding = {
      executionId, attemptId, outcomeId, status: state,
      needsReconciliation: flag(run?.needs_reconciliation),
      acceptedResultId: nonempty(run?.accepted_result_id) ? run.accepted_result_id : null,
      outcomeAccepted: flag(outcome?.raw.accepted), outcomeAnomaly: flag(outcome?.raw.anomaly),
      attemptSettled: flag(attempt?.raw.settled), currentConflict: false,
    };
    result.currentConflict = state !== "resolved" || result.needsReconciliation !== false
      || result.acceptedResultId !== outcomeId || result.outcomeAccepted !== true || result.outcomeAnomaly !== false
      || result.attemptSettled !== true || run?.status !== "completed" || attempt?.raw.status !== "completed" || outcome?.raw.status !== "completed";
    if (result.currentConflict) issue("current_execution_conflict", source, field,
      "Retained provenance does not establish a currently accepted, settled execution free of reconciliation conflicts.");
    return result;
  };

  // Count every catalog-marked output row against each explicitly named
  // execution before duplicate IDs or malformed producer tuples are skipped.
  // Otherwise a surviving valid subset could conceal conflicting declarations.
  const declaredOutputCounts = new Map<string, number>();
  for (const raw of snapshot.models) {
    if (!Array.isArray(raw.provenance) || !raw.provenance.includes("catalog:checkpoint-adoption-v1")) continue;
    const candidates = new Set(raw.provenance.filter((entry): entry is string =>
      typeof entry === "string" && entry.startsWith("execution:") && nonempty(entry.slice(10)))
      .map((entry) => identifier(entry.slice(10))));
    for (const id of candidates) declaredOutputCounts.set(id, (declaredOutputCounts.get(id) ?? 0) + 1);
  }
  const adopted = new Map<string, { model: NodeRef; parents: string[]; edge: Relationship }[]>();
  for (const [key, matches] of rows) {
    if (matches.length !== 1) continue;
    const source = refFromKey(key), raw = matches[0];
    if (source.kind === "branch") {
      requiredLink(raw, "question_id", source, "question", "question_branch", true);
      if (raw.parent_branch_id !== null && raw.parent_branch_id !== undefined)
        requiredLink(raw, "parent_branch_id", source, "branch", "branch_parent");
      for (const id of strings(raw, "record_ids", source)) {
        const recordRef = ref("record", id), record = unique(recordRef);
        add("branch_record", source, recordRef, { source, field: "record_ids",
          membership: !record || !nonempty(record.branch_id) ? "unresolved" : record.branch_id === source.id ? "owned" : "inherited" },
        record && !nonempty(record.branch_id) ? "missing" : undefined);
      }
    } else if (source.kind === "record") {
      if (nonempty(raw.branch_id)) add("branch_record", ref("branch", raw.branch_id), source, { source, field: "branch_id", membership: "owned" });
      else issue("missing_reference", source, "branch_id", "Scientific record has no owning branch.");
      for (const id of strings(raw, "dependencies", source))
        add("record_dependency", source, ref("record", id), { source, field: "dependencies" });
      if (raw.revises !== null && raw.revises !== undefined) requiredLink(raw, "revises", source, "record", "record_revision");
      else if (raw.kind === "revision") issue("missing_reference", source, "revises", "Revision has no predecessor.");
      if (!Array.isArray(raw.evidence)) issue("invalid_field", source, "evidence", "Expected ScientificRecord ArtifactRef entries.");
      else for (const item of raw.evidence) {
        if (!artifact(item) || !["evidence", "development"].includes(String(item.visibility))) {
          issue("invalid_evidence_reference", source, "evidence", "Malformed or restricted reference cannot become visible evidence."); continue;
        }
        const target = ref("evidence", String(item.sha256));
        nodes.set(nodeKey(target), nodes.get(nodeKey(target)) ?? { ref: target, label: target.id, selectable: true, occurrences: 1 });
        add("record_evidence", source, target, { source, field: "evidence" });
      }
    } else if (source.kind === "run") {
      const spec = object(raw.spec) ? raw.spec : null;
      if (nonempty(spec?.branch_id)) {
        const conflict = raw.branch_id !== undefined && raw.branch_id !== spec.branch_id;
        add("run_branch", source, ref("branch", spec.branch_id), { source, field: "spec.branch_id" }, conflict ? "conflicting" : undefined);
      } else if (nonempty(raw.branch_id)) requiredLink(raw, "branch_id", source, "branch", "run_branch");
    } else if (source.kind === "model") {
      const parents = strings(raw, "parents", source);
      for (const id of parents) add("model_parent", source, ref("model", id), { source, field: "parents" });
      const provenance = strings(raw, "provenance", source);
      if (!provenance.includes("catalog:checkpoint-adoption-v1")) {
        if (provenance.some((entry) => ["execution:", "attempt:", "outcome:"].some((prefix) => entry.startsWith(prefix))))
          issue("unrecognized_producer_provenance", source, "provenance", "Producer-like entries lack the supported catalog adoption marker.");
        continue;
      }
      const parts = ["execution:", "attempt:", "outcome:"].map((prefix) =>
        Array.isArray(raw.provenance) ? raw.provenance.filter((p) => typeof p === "string" && p.startsWith(prefix)) as string[] : []);
      if (parts.some((part) => part.length !== 1 || !nonempty(part[0].slice(part[0].indexOf(":") + 1)))) {
        issue("invalid_producer_provenance", source, "provenance", "Catalog producer requires exactly one nonempty execution:, attempt:, and outcome: entry."); continue;
      }
      const [executionId, attemptId, outcomeId] = parts.map((p) => p[0].slice(p[0].indexOf(":") + 1));
      const binding = bind(executionId, attemptId, outcomeId, source, "provenance");
      const edge = add("model_producer", source, ref("run", executionId), { source, field: "provenance", binding }, binding.status);
      adopted.set(executionId, [...(adopted.get(executionId) ?? []), { model: source, parents, edge }]);
    }
  }
  for (const [executionId, declaredCount] of declaredOutputCounts) {
    const outputs = adopted.get(executionId) ?? [];
    const source = ref("run", executionId), sets = new Set(outputs.map((output) => JSON.stringify(output.parents)));
    if (declaredCount !== outputs.length || sets.size !== 1 || outputs.some((output) => !output.parents.length || output.edge.status !== "resolved")) {
      issue("ambiguous_input_models", source, "adopted_models.parents", "Adopted outputs do not provide one consistent, resolved source-model declaration."); continue;
    }
    for (const id of outputs[0].parents) add("run_input_model", source, ref("model", id), {
      source, field: "adopted_models.parents", viaModels: outputs.map((output) => output.model).sort((a, b) => compare(nodeKey(a), nodeKey(b))),
    });
  }

  const supplied = options.evidence ?? [], scope = options.evidenceScope ?? [];
  if (supplied.length > limits.evidenceCount || scope.length > limits.evidenceCount)
    throw new RelationshipProjectionLimitError("Visible evidence count bound exceeded.");
  const counts = new Map<string, number>();
  for (const item of supplied) counts.set(item.sha256, (counts.get(item.sha256) ?? 0) + 1);
  let bytes = 0;
  for (const evidence of supplied) {
    const source = ref("evidence", evidence.sha256), authorization = scope.filter((entry) => entry.sha256 === evidence.sha256);
    if (counts.get(evidence.sha256) !== 1 || authorization.length > 1) {
      issue("ambiguous_evidence", source, "evidenceScope", "Duplicate evidence or authorization entries cannot select an envelope."); continue;
    }
    if (!sha(evidence.sha256) || authorization.length !== 1 || !["evidence", "development"].includes(authorization[0].visibility)) {
      issue("unscoped_evidence", source, "evidenceScope", "Evidence has no single explicitly authorized visible scope."); continue;
    }
    if (evidence.head !== snapshot.head || evidence.read_only !== true) {
      issue("stale_evidence", source, "head", "Evidence does not belong to this read-only snapshot head."); continue;
    }
    if (evidence.text.length > limits.evidenceBytes) throw new RelationshipProjectionLimitError("Evidence text bound exceeded.");
    const size = new TextEncoder().encode(evidence.text).byteLength;
    bytes += size;
    if (size > limits.evidenceBytes || bytes > limits.totalEvidenceBytes) throw new RelationshipProjectionLimitError("Visible evidence byte bound exceeded.");
    if (evidence.size_bytes !== size || evidence.media_type.split(";")[0].trim().toLowerCase() !== "application/json") {
      issue("invalid_evidence", source, "text", "Envelope requires complete application/json evidence with matching byte size."); continue;
    }
    let body: unknown;
    try { body = strictJson(evidence.text); } catch {
      issue("invalid_evaluation", source, "text", "Malformed JSON or duplicate keys; no evaluation links projected."); continue;
    }
    boundedJson(body, limits, limits.evidenceBytes);
    const summary = parseEvidenceSummary(evidence);
    if (!acceptedEnvelope(body) || summary?.kind !== "evaluation" || summary.source !== "acceptance-claim") {
      issue("unsupported_evaluation", source, "text", "No strict accepted-evaluation envelope; raw evidence remains available to the caller."); continue;
    }
    if (!object(body.result.data) || !object(body.result.raw_outputs) || body.result.data.visibility !== "development"
      || body.result.raw_outputs.visibility !== "development" || body.provenance.split !== "dev") {
      issue("restricted_evaluation", source, "result.data", "This projection supports visible development envelopes only; released summaries require a separate contract."); continue;
    }
    const binding = bind(summary.executionId, String(body.provenance.attempt_id), String(body.provenance.outcome_id), source, "provenance");
    const evaluationRun = unique(ref("run", summary.executionId));
    const evaluationOutcome = outcomes.get(binding.outcomeId);
    const specification = object(evaluationRun?.spec) ? evaluationRun.spec : null;
    const receipt = evaluationOutcome?.length === 1 && object(evaluationOutcome[0].raw.receipt) ? evaluationOutcome[0].raw.receipt : null;
    if ((nonempty(specification?.request_sha256) && specification.request_sha256 !== body.provenance.request_sha256)
      || (nonempty(receipt?.manifest_sha256) && receipt.manifest_sha256 !== body.provenance.manifest_sha256)) {
      if (binding.status === "resolved") binding.status = "conflicting";
      binding.currentConflict = true;
      issue("evaluation_provenance_conflict", source, "provenance", "Envelope request/manifest provenance conflicts with the selected snapshot execution.");
    }
    nodes.set(nodeKey(source), { ref: source, label: "Evaluation evidence", selectable: true, occurrences: 1,
      evaluation: { ...summary, coordinatorAcceptance: "unverified" } });
    add("evaluation_model", source, ref("model", summary.modelId), { source, field: "result.model_id", coordinatorAcceptance: "unverified" });
    add("evaluation_execution", source, ref("run", summary.executionId), {
      source, field: "result.execution_id / provenance.attempt_id / provenance.outcome_id", binding, coordinatorAcceptance: "unverified",
    }, binding.status);
  }
  for (const entry of scope) if (!supplied.some((item) => item.sha256 === entry.sha256))
    issue("evidence_unavailable", ref("evidence", entry.sha256), "evidenceScope", "Scoped evidence was not supplied; no discovery or fetch performed.");

  edges.sort((a, b) => compare(a.id, b.id));
  const outgoing: Record<string, Relationship[]> = Object.create(null), incoming: Record<string, Relationship[]> = Object.create(null);
  for (const edge of edges) {
    (outgoing[nodeKey(edge.from)] ??= []).push(edge);
    (incoming[nodeKey(edge.to)] ??= []).push(edge);
  }
  // Iterative DFS only checks declared ancestry/dependency cycles; no traversal
  // infers scientific support, contradiction targets, or tests_hypothesis edges.
  const cycleKinds = new Set<RelationshipKind>(["branch_parent", "model_parent", "record_dependency", "record_revision"]);
  const colors = new Map<string, number>();
  for (const key of [...nodes.keys()].sort(compare)) {
    if (colors.has(key)) continue;
    const stack = [{ key, offset: 0 }]; colors.set(key, 1);
    while (stack.length) {
      const frame = stack[stack.length - 1], links = outgoing[frame.key] ?? [];
      if (frame.offset >= links.length) { colors.set(frame.key, 2); stack.pop(); continue; }
      const edge = links[frame.offset++];
      if (!cycleKinds.has(edge.kind) || edge.status !== "resolved") continue;
      const target = nodeKey(edge.to);
      if (colors.get(target) === 1) issue("declared_cycle", edge.from, edge.provenance.field, "Declared ancestry/dependencies contain a cycle; links are retained without recursive inference.");
      else if (!colors.has(target)) { colors.set(target, 1); stack.push({ key: target, offset: 0 }); }
    }
  }
  issues.sort((a, b) => compare(JSON.stringify(a), JSON.stringify(b)));
  return { head: snapshot.head, nodes: [...nodes.values()].sort((a, b) => compare(nodeKey(a.ref), nodeKey(b.ref))), edges, issues, outgoing, incoming,
    limitations: ["Snapshot metadata and supplied visible evidence only; no catalog discovery or reads are performed.",
      "Evaluation JSON claims never verify coordinator acceptance, metric correctness, or release authorization.",
      "Only exact declared relationships are shown; dependencies do not imply support or disproof, and byte hashes do not identify a unique model.",
      "Only development accepted-evaluation envelopes are linked; confirmation releases and uncited catalog results require additional service/catalog contracts."] };
}

/** Incoming entries are reverse navigation of the same declared edges, not new scientific claims. */
export function relationshipsFor(projection: RelationshipProjection, selection: NodeRef) {
  return { outgoing: projection.outgoing[nodeKey(selection)] ?? [], incoming: projection.incoming[nodeKey(selection)] ?? [] };
}
