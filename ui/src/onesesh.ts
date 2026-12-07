/** Presentation contracts only; these types do not grant execution authority. */
export interface HumanSnapshot {
  schema_version: 1;
  session_id: string;
  version: number;
  focus_branch_id: string | null;
  messages: { message_id: string; text: string; branch_id: string | null; ordinal: number }[];
  attention_events: { ordinal: number; from_branch_id: string | null; to_branch_id: string | null; after_message_id: string | null }[];
  head: string;
  read_only: true;
}
export interface InvestigationView {
  branch_id: string;
  label: string;
  mode?: "exploration" | "planning" | "execution";
  mode_version?: number;
  plan_digest?: string | null;
  work_status?: string;
}
export interface ResultArrivalView {
  outcome_id: string;
  execution_id: string;
  branch_id: string;
  ordinal: number;
  seen: boolean;
  observed_status: string;
  current_execution_status: string;
  coordinator_accepted: boolean;
  needs_reconciliation: boolean;
  anomaly: boolean;
  acceptance_contested: boolean;
  artifacts: { sha256: string; size_bytes: number; purpose: string; integrity: string }[];
  restricted_or_missing_artifact_count: number;
}
/** Optional model interpretations, never inferred from client-side keywords. */
export interface PaletteAnnotation {
  id: string;
  label: string;
  annotation_version: string;
  source_message_ids: string[];
}
/** Sanitized visible request material only. Private continuations must be excluded upstream. */
export interface RequestContextView {
  request_id: string;
  items: {
    id: string;
    label: string;
    source_ref: string;
    category: "intent" | "evidence" | "prior_work" | "assumption" | "open_question";
    disposition: "available" | "selected" | "delivered" | "omitted";
    measured_bytes?: number;
    omission_reason?: string;
  }[];
  coverage_note: string;
}
const object = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const nonempty = (x: unknown): x is string => typeof x === "string" && x.length > 0;
const nullable = (x: unknown) => x === null || nonempty(x);
const ordinal = (x: unknown) => Number.isSafeInteger(x) && (x as number) >= 0;

export function parseHumanSnapshot(value: unknown): HumanSnapshot {
  if (!object(value) || value.schema_version !== 1 || value.read_only !== true ||
      !nonempty(value.session_id) || !nonempty(value.head) || !ordinal(value.version) ||
      !nullable(value.focus_branch_id) || !Array.isArray(value.messages) || !Array.isArray(value.attention_events)) {
    throw new Error("Unsupported human-session snapshot");
  }
  const ids = new Set<string>();
  const ordinals = new Set<number>();
  for (const message of value.messages) {
    if (!object(message) || !nonempty(message.message_id) || typeof message.text !== "string" ||
        !nullable(message.branch_id) || !ordinal(message.ordinal) || ids.has(message.message_id) || ordinals.has(message.ordinal as number)) {
      throw new Error("Invalid human message");
    }
    ids.add(message.message_id); ordinals.add(message.ordinal as number);
  }
  for (const event of value.attention_events) {
    if (!object(event) || !ordinal(event.ordinal) || !nullable(event.from_branch_id) || !nullable(event.to_branch_id) ||
        !nullable(event.after_message_id) || ordinals.has(event.ordinal as number)) throw new Error("Invalid attention event");
    ordinals.add(event.ordinal as number);
  }
  const snapshot = value as unknown as HumanSnapshot;
  const timeline = [
    ...snapshot.messages.map((message) => ({ kind: "message" as const, item: message })),
    ...snapshot.attention_events.map((event) => ({ kind: "attention" as const, item: event })),
  ].sort((a, b) => a.item.ordinal - b.item.ordinal);
  if (timeline.length !== snapshot.version) throw new Error("Incomplete human-session history");
  let focus: string | null = null;
  let latestMessage: string | null = null;
  for (const [index, entry] of timeline.entries()) {
    if (entry.item.ordinal !== index + 1) throw new Error("Noncontiguous human-session history");
    if (entry.kind === "message") {
      if (entry.item.branch_id !== focus) throw new Error("Message focus does not match attention history");
      latestMessage = entry.item.message_id;
    } else {
      if (entry.item.from_branch_id !== focus || entry.item.after_message_id !== latestMessage) {
        throw new Error("Broken attention history");
      }
      focus = entry.item.to_branch_id;
    }
  }
  if (focus !== snapshot.focus_branch_id) throw new Error("Snapshot focus does not match attention history");
  return snapshot;
}
export function modeLabel(mode: InvestigationView["mode"]): string {
  return mode ? { exploration: "Exploration", planning: "Planning", execution: "Execution" }[mode] : "Mode not recorded";
}
export function branchLabel(id: string | null, investigations: InvestigationView[]): string {
  if (id === null) return "No investigation selected";
  return investigations.find((item) => item.branch_id === id)?.label ?? id;
}
export function orderedMessages(snapshot: HumanSnapshot): HumanSnapshot["messages"] {
  return [...snapshot.messages].sort((a, b) => a.ordinal - b.ordinal);
}
