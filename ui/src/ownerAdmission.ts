import { isObject } from "./model.ts";
import type { CommandEnvelope } from "./commands.ts";
import type { ContinuityInput, ContinuityState } from "./ownerContinuity.ts";
import type { JsonObject } from "./types.ts";

export const ADMISSION_SCHEMA = "onesesh-owner-admission/1";
export const ADMISSION_RECEIPT = "onesesh-owner-admission-receipt/1";
export type AdmissionSource = Readonly<{branch_id: string; ordinal: number; text_sha256: string}>;
const hash = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
export const admissionIdentifier = (v: unknown): v is string =>
  typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(v);
const keys = (v: JsonObject, expected: string[]) => Object.keys(v).sort().join() === expected.sort().join();
export function validAdmissionSource(v: unknown): v is AdmissionSource {
  return isObject(v) && keys(v, ["branch_id", "ordinal", "text_sha256"]) && admissionIdentifier(v.branch_id) &&
    Number.isSafeInteger(v.ordinal) && Number(v.ordinal) >= 1 && hash(v.text_sha256);
}
export const ownerScopedCommand = (type: string) => type.startsWith("human_") || type === "lab_enqueue";

/** Explicit command discovery plus the already verified single-head owner read. */
export function admissionAvailability(raw: unknown, continuity: ContinuityState): "available" | "unavailable" | "conflicting" {
  if (!isObject(raw) || raw.supported_owner_admission === undefined) return "unavailable";
  const cap = raw.supported_owner_admission;
  return isObject(cap) && keys(cap, ["schema", "command", "receipt_schema", "human_session_id", "coordinator_id", "dispatch_authorized"]) &&
    cap.schema === ADMISSION_SCHEMA && cap.command === "lab_enqueue" && cap.receipt_schema === ADMISSION_RECEIPT &&
    cap.dispatch_authorized === false && hash(raw.coordinator_id) && cap.coordinator_id === raw.coordinator_id &&
    continuity.phase === "ready" && raw.read_only === true && raw.head === continuity.value.head &&
    raw.configured_human_session_id === continuity.value.human_session_id && cap.human_session_id === continuity.value.human_session_id &&
    admissionIdentifier(cap.human_session_id) ? "available" : "conflicting";
}
export function admissionCandidate(input: ContinuityInput): boolean {
  return admissionIdentifier(input.message_id) && input.admission === null && input.delivery_validity === "not_admitted" &&
    input.destination === null && input.binding === null && input.acknowledgement === null &&
    validAdmissionSource({branch_id: input.branch_id, ordinal: input.ordinal, text_sha256: input.text_sha256});
}

/** Original Python canonical hash: ASCII IDs, sorted keys, no expected_head. */
export async function admissionRequestHash(command: CommandEnvelope, owner: string): Promise<string> {
  if (command.type !== "lab_enqueue" || !admissionIdentifier(owner) ||
      !admissionIdentifier(command.payload.item_id) || !admissionIdentifier(command.payload.message_id))
    throw new Error("Exact admission owner and identifiers required.");
  const value = JSON.stringify({payload: {item_id: command.payload.item_id, message_id: command.payload.message_id},
    session_id: owner, type: "lab_enqueue"});
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))),
    (x) => x.toString(16).padStart(2, "0")).join("");
}

export async function validAdmissionReceipt(value: unknown, command: CommandEnvelope, coordinator: string,
  owner: string, source: AdmissionSource): Promise<boolean> {
  if (!isObject(value) || !keys(value, ["schema", "coordinator_id", "human_session_id", "command_id", "command_type",
      "request_hash", "request_hash_scope", "journal_namespace", "item_id", "message_id", "source", "status", "result",
      "observed_head", "read_only", "resend_authorized"]) || value.schema !== ADMISSION_RECEIPT ||
      value.coordinator_id !== coordinator || !hash(coordinator) || value.human_session_id !== owner ||
      command.type !== "lab_enqueue" || value.command_type !== "lab_enqueue" || value.command_id !== command.command_id ||
      value.request_hash_scope !== "configured-owner-type-payload" || value.journal_namespace !== "onesesh.command_service.command.v1:" ||
      value.item_id !== command.payload.item_id || value.message_id !== command.payload.message_id ||
      !validAdmissionSource(source) || !validAdmissionSource(value.source) ||
      value.source.branch_id !== source.branch_id || value.source.ordinal !== source.ordinal || value.source.text_sha256 !== source.text_sha256 ||
      !hash(value.observed_head) || value.read_only !== true || value.resend_authorized !== false ||
      typeof value.status !== "string" || !["not_observed", "consumed_unresolved", "completed"].includes(value.status)) return false;
  if (value.status === "completed") {
    const r = value.result;
    if (!isObject(r) || !keys(r, ["item_id", "status", "duplicate", "head"]) || r.item_id !== command.payload.item_id ||
      typeof r.status !== "string" || !["pending", "request_bound", "acknowledged"].includes(r.status) || typeof r.duplicate !== "boolean" || !hash(r.head)) return false;
  } else if (value.result !== null) return false;
  return value.request_hash === await admissionRequestHash(command, owner);
}
