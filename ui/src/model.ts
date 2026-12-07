import type {
  Entity,
  EntityKind,
  JsonObject,
  JsonValue,
  ReadModel,
  Selection,
  Snapshot,
} from "./types.ts";

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isJson(value: unknown): value is JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean")
    return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJson);
  return isObject(value) && Object.values(value).every(isJson);
}

export function parseSnapshot(value: unknown): Snapshot {
  if (
    !isObject(value) ||
    !isJson(value) ||
    value.schema_version !== 1 ||
    value.read_only !== true ||
    typeof value.paused !== "boolean"
  ) {
    throw new Error(
      "The service returned an unsupported snapshot. This inspector requires a read-only schema 1 response.",
    );
  }
  if (
    value.head !== null &&
    typeof value.head !== "string" &&
    typeof value.head !== "number"
  ) {
    throw new Error("The snapshot has no valid revision head.");
  }
  if (value.coordinator_id !== undefined &&
      (typeof value.coordinator_id !== "string" || !/^[a-f0-9]{64}$/.test(value.coordinator_id)))
    throw new Error("The snapshot has no valid coordinator identity.");
  for (const key of [
    "questions",
    "branches",
    "models",
    "runs",
    "records",
  ] as const) {
    if (!Array.isArray(value[key]) || !value[key].every(isObject)) {
      throw new Error(`The snapshot has no valid ${key} collection.`);
    }
  }
  if (!isObject(value.budget))
    throw new Error("The snapshot has no valid budget record.");
  if (value.supported_owner_commands !== undefined &&
      (!Array.isArray(value.supported_owner_commands) ||
       !value.supported_owner_commands.every((kind) => typeof kind === "string") ||
       new Set(value.supported_owner_commands).size !== value.supported_owner_commands.length))
    throw new Error("The snapshot has no valid supported command declaration.");
  return value as unknown as Snapshot;
}

export function field(raw: JsonObject, ...keys: string[]): string | null {
  for (const key of keys) {
    const value = raw[key];
    if (typeof value === "string" && value.length > 0) return value;
    if (typeof value === "number" && Number.isFinite(value))
      return String(value);
  }
  return null;
}

export function readable(value: string): string {
  return value.replaceAll("_", " ");
}

export function digestLabel(value: string): string {
  if (value.startsWith("unidentified:")) return "Identifier not recorded";
  return value.length > 24 ? `${value.slice(0, 12)}…${value.slice(-6)}` : value;
}

export function budgetAmount(value: JsonValue | undefined): string {
  if (value === undefined || value === null) return "Not recorded";
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    return "Outside precise display range";
  const nanos = BigInt(value);
  const dollars = (nanos / 1_000_000_000n).toLocaleString("en-US");
  const fraction = (nanos % 1_000_000_000n)
    .toString()
    .padStart(9, "0")
    .replace(/0+$/, "")
    .padEnd(2, "0");
  return `$${dollars}.${fraction}`;
}

// Only explicit evidence references are candidates; model/checkpoint digests are never inferred.
export function evidenceDigests(raw: JsonObject): string[] {
  const found = new Set<string>();
  const add = (value: JsonValue | undefined) => {
    if (typeof value === "string" && /^[a-f0-9]{64}$/.test(value))
      found.add(value);
    else if (Array.isArray(value)) value.forEach(add);
    else if (isObject(value)) {
      add(value.sha256);
      add(value.evidence_sha256);
      add(value.artifact_sha256);
    }
  };
  add(raw.evidence_sha256);
  add(raw.evidence);
  add(raw.evidence_refs);
  add(raw.visible_evidence);
  add(raw.verified_load_receipt);
  if (Array.isArray(raw.outcomes)) {
    for (const outcome of raw.outcomes) {
      if (isObject(outcome)) add(outcome.visible_artifacts);
    }
  }
  if (raw.visibility === "visible" || raw.classification === "visible_evidence")
    add(raw.artifact_sha256);
  return [...found];
}

function normalize(kind: EntityKind, raw: JsonObject, index: number): Entity {
  const id =
    field(
      raw,
      "id",
      `${kind}_id`,
      ...(kind === "run" ? ["execution_id"] : []),
    ) ?? `unidentified:${kind}:${index}`;
  return {
    id,
    kind,
    label:
      field(raw, "title", "name", "question", "statement", "label", "text") ??
      (id.startsWith("unidentified:") ? "Identifier not recorded" : id),
    status: field(raw, "status", "state", "load_status"),
    questionId: field(raw, "question_id"),
    branchId: field(raw, "branch_id"),
    modelId: field(raw, "model_id"),
    runId: field(raw, "run_id", "execution_id"),
    parentId: field(raw, "parent_id", `parent_${kind}_id`),
    evidence: evidenceDigests(raw),
    raw,
  };
}

export function toReadModel(snapshot: Snapshot): ReadModel {
  return {
    snapshot,
    questions: snapshot.questions.map((raw, i) =>
      normalize("question", raw, i),
    ),
    branches: snapshot.branches.map((raw, i) => normalize("branch", raw, i)),
    models: snapshot.models.map((raw, i) => normalize("model", raw, i)),
    runs: snapshot.runs.map((raw, i) => normalize("run", raw, i)),
    records: snapshot.records.map((raw, i) => normalize("record", raw, i)),
  };
}

export function entities(model: ReadModel): Entity[] {
  return [
    ...model.questions,
    ...model.branches,
    ...model.models,
    ...model.runs,
    ...model.records,
  ];
}

export function selectedEntity(
  model: ReadModel,
  selection: Selection,
): Entity | null {
  return selection
    ? (entities(model).find(
        (entity) =>
          entity.kind === selection.kind && entity.id === selection.id,
      ) ?? null)
    : null;
}

export function isLinked(
  entity: Entity,
  selected: Entity | null,
  model: ReadModel,
): boolean {
  if (!selected) return false;
  if (entity.kind === selected.kind && entity.id === selected.id) return true;
  const run =
    selected.kind === "run"
      ? selected
      : model.runs.find((candidate) => candidate.id === selected.runId);
  const branchId =
    selected.kind === "branch"
      ? selected.id
      : (selected.branchId ?? run?.branchId);
  const modelId =
    selected.kind === "model"
      ? selected.id
      : (selected.modelId ?? run?.modelId);
  const questionId =
    selected.kind === "question"
      ? selected.id
      : (selected.questionId ??
        run?.questionId ??
        model.branches.find((branch) => branch.id === branchId)?.questionId);
  if (entity.kind === "question") return entity.id === questionId;
  if (entity.kind === "branch") {
    return (
      entity.id === branchId ||
      (selected.kind === "question" && entity.questionId === selected.id) ||
      (selected.kind === "model" &&
        model.runs.some(
          (item) => item.modelId === selected.id && item.branchId === entity.id,
        )) ||
      (selected.kind === "branch" &&
        (entity.parentId === selected.id || selected.parentId === entity.id))
    );
  }
  if (entity.kind === "model") {
    return (
      entity.id === modelId ||
      (selected.kind === "branch" &&
        model.runs.some(
          (item) => item.branchId === branchId && item.modelId === entity.id,
        )) ||
      (selected.kind === "question" &&
        model.runs.some(
          (item) =>
            item.modelId === entity.id && isLinked(item, selected, model),
        )) ||
      (selected.kind === "model" &&
        ((Array.isArray(selected.raw.parents) &&
          selected.raw.parents.includes(entity.id)) ||
          (Array.isArray(entity.raw.parents) &&
            entity.raw.parents.includes(selected.id))))
    );
  }
  if (entity.kind === "run") {
    if (selected.kind === "record") return entity.id === selected.runId;
    if (selected.kind === "question")
      return (
        entity.questionId === questionId ||
        model.branches.some(
          (branch) =>
            branch.id === entity.branchId && branch.questionId === questionId,
        )
      );
    if (selected.kind === "branch") return entity.branchId === branchId;
    if (selected.kind === "model") return entity.modelId === modelId;
    return false;
  }
  if (entity.kind === "record") {
    if (run) return entity.runId === run.id;
    if (selected.kind === "branch")
      return (
        entity.branchId === branchId ||
        (Array.isArray(selected.raw.record_ids) &&
          selected.raw.record_ids.includes(entity.id)) ||
        model.runs.some(
          (item) => item.id === entity.runId && item.branchId === branchId,
        )
      );
    if (selected.kind === "model")
      return (
        entity.modelId === modelId ||
        model.runs.some(
          (item) => item.id === entity.runId && item.modelId === modelId,
        )
      );
    if (selected.kind === "question")
      return (
        entity.questionId === questionId ||
        model.runs.some(
          (item) => item.id === entity.runId && isLinked(item, selected, model),
        )
      );
  }
  return false;
}

export function filterRuns(
  model: ReadModel,
  questionId: string,
  query: string,
): Entity[] {
  const needle = query.trim().toLowerCase();
  return model.runs.filter((run) => {
    const branch = model.branches.find((item) => item.id === run.branchId);
    if (
      questionId &&
      run.questionId !== questionId &&
      branch?.questionId !== questionId
    )
      return false;
    return (
      !needle ||
      [run.id, run.label, run.status, run.branchId, run.modelId].some((value) =>
        value?.toLowerCase().includes(needle),
      )
    );
  });
}

export function branchDepth(branch: Entity, branches: Entity[]): number {
  let depth = 0;
  let current = branch;
  const visited = new Set([branch.id]);
  while (current.parentId) {
    const parent = branches.find(
      (candidate) => candidate.id === current.parentId,
    );
    if (!parent || visited.has(parent.id)) break;
    visited.add(parent.id);
    current = parent;
    depth += 1;
  }
  return depth;
}

export function linkedEvidence(
  model: ReadModel,
  selected: Entity | null,
): string[] {
  if (!selected) return [];
  return [
    ...new Set(
      [
        selected,
        ...model.records.filter((record) => isLinked(record, selected, model)),
      ].flatMap((entity) => entity.evidence),
    ),
  ];
}
