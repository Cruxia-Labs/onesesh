import type { CommandEnvelope } from "./commands.ts";
import type { JsonObject } from "./types.ts";

export const SELECTION_SCHEMA = "future-context-selection/1";
export const SELECTION_RECEIPT = "future-context-selection-receipt/2";
export type SelectionCommand = "human_context_selection" | "human_context_selection_apply";
export const selectionCommand = (type: string): type is SelectionCommand =>
  type === "human_context_selection" || type === "human_context_selection_apply";
export const contextHash = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
export const contextId = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_.:-]{1,200}$/.test(v);
export const contextInt = (v: unknown, min = 0, max = 100000): v is number =>
  Number.isSafeInteger(v) && Number(v) >= min && Number(v) <= max;
export function contextRequire(v: unknown): asserts v {
  if (!v) throw new Error("Future context could not be verified. Refresh the snapshot; no choice was sent.");
}
export function contextKeys(v: unknown, keys: string[]): asserts v is Record<string, unknown> {
  contextRequire(v !== null && typeof v === "object" && !Array.isArray(v) &&
    Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k)));
}
export function contextIds(v: unknown): string[] {
  contextRequire(Array.isArray(v) && v.length <= 128 && v.every(contextHash) &&
    v.every((x, i) => i === 0 || v[i - 1] < x));
  return [...v];
}
export const SELECTION_CAPABILITY = {
  schema: SELECTION_SCHEMA, commands: ["human_context_selection", "human_context_selection_apply"],
  material: "optional_owned_evidence", discussion_followups: true, deferred_requires_explicit_apply: true,
  initial_request: false, workers: false, model_written: false, protocol_pruning: false, prior_exposure_revocation: false,
} as const;
export function selectionCapability(value: unknown): boolean {
  try {
    contextKeys(value, Object.keys(SELECTION_CAPABILITY));
    return Object.entries(SELECTION_CAPABILITY).every(([k, v]) => Array.isArray(v)
      ? Array.isArray(value[k]) && JSON.stringify(value[k]) === JSON.stringify(v) : value[k] === v);
  } catch { return false; }
}
export function selectionAdvertised(snapshot: unknown): boolean {
  if (!snapshot || typeof snapshot !== "object") return false;
  const cap = (snapshot as Record<string, unknown>).supported_future_context_selection;
  try {
    contextKeys(cap, [...Object.keys(SELECTION_CAPABILITY), "receipt_schema"]);
    return cap.receipt_schema === SELECTION_RECEIPT &&
      selectionCapability(Object.fromEntries(Object.entries(cap).filter(([k]) => k !== "receipt_schema")));
  } catch { return false; }
}
export interface SelectionRecord {
  revision: number; pins: string[]; excludes: string[]; status: "applied" | "pending_boundary";
  applied_version: number | null; pending_selection_revision: number | null;
}
export interface FutureSelection {
  schema: typeof SELECTION_SCHEMA; human_session_id: string; session_id: string; head: string;
  session_version: number; selection_revision: number; effective: SelectionRecord | null; pending: SelectionRecord | null;
  boundary: {compatible: boolean; obligations: {execution_id: string; attempt_id: string;
    request_session_version: number; request_sha256: string; execution_status: string; attempt_status: string;
    needs_reconciliation: boolean; bound: boolean}[];
    conversation: {outcome: string; pending_provider: boolean; pending_tools: boolean}};
  read_only: true; automatic_application: false; application_authorized: false;
  application_revalidates_original_guards: true; capability: typeof SELECTION_CAPABILITY; private_protocol_visible: false;
}
function record(raw: unknown, status: SelectionRecord["status"], version: number, revision: number): SelectionRecord | null {
  if (raw === null) return null;
  contextKeys(raw, ["revision", "pins", "excludes", "status", "applied_version", "pending_selection_revision"]);
  const pins = contextIds(raw.pins), excludes = contextIds(raw.excludes);
  contextRequire(contextInt(raw.revision, 1, revision) && raw.status === status && !pins.some(x => excludes.includes(x)));
  if (status === "applied") {
    contextRequire(contextInt(raw.applied_version, 2, version) && (raw.pending_selection_revision === null ||
      contextInt(raw.pending_selection_revision, 1, raw.revision - 1)));
  } else contextRequire(raw.revision === revision && raw.applied_version === null && raw.pending_selection_revision === null);
  return {revision: raw.revision, pins, excludes, status,
    applied_version: raw.applied_version as number | null, pending_selection_revision: raw.pending_selection_revision as number | null};
}
export function parseFutureSelection(raw: unknown, owner: string, actor: string, head: string,
  requestVersion: number): FutureSelection {
  contextKeys(raw, ["schema", "human_session_id", "session_id", "head", "session_version", "selection_revision",
    "effective", "pending", "boundary", "read_only", "automatic_application", "application_authorized",
    "application_revalidates_original_guards", "capability", "private_protocol_visible"]);
  contextRequire(contextId(owner) && contextId(actor) && contextHash(head) && raw.schema === SELECTION_SCHEMA &&
    raw.human_session_id === owner && raw.session_id === actor && raw.head === head &&
    contextInt(raw.session_version, requestVersion) && contextInt(raw.selection_revision, 0, 256) &&
    raw.read_only === true && raw.automatic_application === false && raw.application_authorized === false &&
    raw.application_revalidates_original_guards === true && raw.private_protocol_visible === false &&
    selectionCapability(raw.capability));
  const effective = record(raw.effective, "applied", raw.session_version, raw.selection_revision);
  const pending = record(raw.pending, "pending_boundary", raw.session_version, raw.selection_revision);
  contextRequire(raw.selection_revision === 0 ? !effective && !pending :
    pending ? (!effective || effective.revision < pending.revision) : effective?.revision === raw.selection_revision);
  contextKeys(raw.boundary, ["compatible", "obligations", "conversation"]);
  const b = raw.boundary;
  contextKeys(b.conversation, ["outcome", "pending_provider", "pending_tools"]);
  contextRequire(typeof b.compatible === "boolean" && Array.isArray(b.obligations) && b.obligations.length <= 4096 * 64 &&
    ["ready", "awaiting_tools", "refused", "incomplete"].includes(b.conversation.outcome as string) &&
    typeof b.conversation.pending_provider === "boolean" && typeof b.conversation.pending_tools === "boolean");
  const statuses = ["queued", "dispatching", "running", "uncertain", "completed", "refused", "failed", "cancelled_unsent"];
  const obligations = b.obligations.map(row => {
    contextKeys(row, ["execution_id", "attempt_id", "request_session_version", "request_sha256",
      "execution_status", "attempt_status", "needs_reconciliation", "bound"]);
    contextRequire(contextId(row.execution_id) && contextId(row.attempt_id) && contextInt(row.request_session_version, 1) &&
      contextHash(row.request_sha256) && statuses.includes(row.execution_status as string) &&
      statuses.includes(row.attempt_status as string) && typeof row.needs_reconciliation === "boolean" && typeof row.bound === "boolean");
    return {execution_id: row.execution_id, attempt_id: row.attempt_id, request_session_version: row.request_session_version,
      request_sha256: row.request_sha256, execution_status: row.execution_status as string, attempt_status: row.attempt_status as string,
      needs_reconciliation: row.needs_reconciliation, bound: row.bound};
  });
  contextRequire(new Set(obligations.map(x => x.attempt_id)).size === obligations.length);
  if (b.compatible) contextRequire(!obligations.length && b.conversation.outcome === "ready" &&
    !b.conversation.pending_provider && !b.conversation.pending_tools);
  return {schema: SELECTION_SCHEMA, human_session_id: owner, session_id: actor, head,
    session_version: raw.session_version, selection_revision: raw.selection_revision, effective, pending,
    boundary: {compatible: b.compatible, obligations, conversation: {outcome: b.conversation.outcome as string,
      pending_provider: b.conversation.pending_provider, pending_tools: b.conversation.pending_tools}},
    read_only: true, automatic_application: false, application_authorized: false,
    application_revalidates_original_guards: true,
    capability: {...SELECTION_CAPABILITY, commands: ["human_context_selection", "human_context_selection_apply"]},
    private_protocol_visible: false};
}
export function validateSelectionPayload(type: SelectionCommand, raw: unknown): asserts raw is JsonObject {
  contextKeys(raw, ["destination_id", "expected_session_version", "expected_selection_revision",
    ...(type === "human_context_selection" ? ["pins", "excludes"] : ["pending_selection_revision"])]);
  contextRequire(contextId(raw.destination_id) && contextInt(raw.expected_session_version, 1) &&
    contextInt(raw.expected_selection_revision, 0, 255));
  if (type === "human_context_selection") {
    const pins = contextIds(raw.pins), excludes = contextIds(raw.excludes);
    contextRequire(!pins.some(x => excludes.includes(x)));
  } else contextRequire(contextInt(raw.pending_selection_revision, 1, 255) &&
    raw.pending_selection_revision === raw.expected_selection_revision);
}
export function selectionPayload(value: FutureSelection, choice?: {pins: string[]; excludes: string[]}): JsonObject {
  const base = {destination_id: value.session_id, expected_session_version: value.session_version,
    expected_selection_revision: value.selection_revision};
  if (!choice) contextRequire(value.pending && value.boundary.compatible);
  const result = choice ? {...base, pins: [...choice.pins].sort(), excludes: [...choice.excludes].sort()} :
    {...base, pending_selection_revision: value.pending!.revision};
  validateSelectionPayload(choice ? "human_context_selection" : "human_context_selection_apply", result);
  return result;
}

/** Exact ASCII closed envelope; not the older configured-owner/type/payload hash. */
export async function selectionRequestHash(command: CommandEnvelope): Promise<string> {
  contextRequire(selectionCommand(command.type) && contextId(command.command_id) && contextHash(command.expected_head));
  validateSelectionPayload(command.type, command.payload);
  const p = Object.fromEntries(Object.entries(command.payload).sort(([a], [b]) => a.localeCompare(b)));
  const raw = JSON.stringify({command_id: command.command_id, expected_head: command.expected_head, payload: p, type: command.type});
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw)))]
    .map(x => x.toString(16).padStart(2, "0")).join("");
}
export function selectionReceiptShape(value: unknown, command: CommandEnvelope, owner?: string, coordinator?: string): value is JsonObject {
  try {
    contextRequire(owner && contextId(owner) && selectionCommand(command.type));
    validateSelectionPayload(command.type, command.payload);
    contextKeys(value, ["schema", "coordinator_id", "command_id", "request_sha256", "human_session_id", "read_only",
      "resend_authorized", "dispatch_authorized", "observed_head", "status", "selection",
      ...((value as Record<string, unknown>)?.status === "committed" ? ["committed_head"] : [])]);
    contextRequire(value.schema === SELECTION_RECEIPT && contextHash(value.coordinator_id) &&
      (coordinator === undefined || value.coordinator_id === coordinator) && value.command_id === command.command_id &&
      value.human_session_id === owner && contextHash(value.request_sha256) && value.read_only === true &&
      value.resend_authorized === false && value.dispatch_authorized === false && contextHash(value.observed_head));
    if (value.status === "not_observed") return value.selection === null;
    contextRequire(value.status === "committed" && contextHash(value.committed_head));
    contextKeys(value.selection, ["revision", "status", "selection_sha256", "applied_session_version"]);
    const r = value.selection;
    contextRequire(r.revision === Number(command.payload.expected_selection_revision) + 1 && contextHash(r.selection_sha256));
    return r.status === "applied" ? r.applied_session_version === Number(command.payload.expected_session_version) + 1 :
      r.status === "pending_boundary" && r.applied_session_version === null && command.type === "human_context_selection";
  } catch { return false; }
}
export async function validSelectionReceipt(value: unknown, command: CommandEnvelope, owner: string, coordinator: string): Promise<boolean> {
  return contextHash(coordinator) && selectionReceiptShape(value, command, owner, coordinator) &&
    value.request_sha256 === await selectionRequestHash(command);
}
