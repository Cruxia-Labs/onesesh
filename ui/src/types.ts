export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | JsonObject;
export type JsonObject = { [key: string]: JsonValue };

export type Snapshot = {
  schema_version: 1;
  coordinator_id?: string;
  read_only: true;
  head: string | number | null;
  paused: boolean;
  supported_owner_commands?: string[];
  questions: JsonObject[];
  branches: JsonObject[];
  models: JsonObject[];
  runs: JsonObject[];
  records: JsonObject[];
  budget: JsonObject;
};

export type EntityKind = "question" | "branch" | "model" | "run" | "record";
export type Entity = {
  id: string;
  kind: EntityKind;
  label: string;
  status: string | null;
  questionId: string | null;
  branchId: string | null;
  modelId: string | null;
  runId: string | null;
  parentId: string | null;
  evidence: string[];
  raw: JsonObject;
};

export type ReadModel = {
  snapshot: Snapshot;
  questions: Entity[];
  branches: Entity[];
  models: Entity[];
  runs: Entity[];
  records: Entity[];
};

export type Selection = { kind: EntityKind; id: string } | null;
export type Evidence = {
  sha256: string;
  media_type: string;
  text: string;
  size_bytes: number;
  read_only: true;
  head: string | number | null;
};

export type RemoteState<T> =
  | { phase: "idle" }
  | { phase: "loading" }
  | { phase: "ready"; value: T }
  | { phase: "error"; message: string };
