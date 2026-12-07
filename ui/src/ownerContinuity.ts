import { validateHumanPlan, type HumanMode } from "./commands.ts";
import type { JsonObject } from "./types.ts";

/** Read-only producer146 contract. No request, command, authority or repair API. */
export interface ContinuityInput {
  message_id: string; ordinal: number; branch_id: string | null;
  event_seq: number; event_hash: string; text_sha256: string; text_bytes: number;
  admission: {item_id: string; status: "pending"} | null;
  destination: {session_id: string; route_name: string; purpose: "discussion" | "worker" | null; version: number;
    assembly_membership?: "current" | "outside_current_assembly"} | null;
  binding: {request_sha256: string; execution_id: string; attempt_id: string; destination_version: number} | null;
  acknowledgement: {outcome_id: string; execution_id: string; attempt_id: string; provider_status: "completed" | "refused"} | null;
  delivery_validity: "not_admitted" | "pending" | "request_bound" | "verified_consumed" | "retained_ack_unverified";
}
export interface ContinuityInvestigation {
  branch_id: string; mode: HumanMode; mode_version: number; plan_digest: string | null;
  accepted_plan: JsonObject | null; plan_availability: "none" | "verified"; decisions: "not_instrumented";
}
export interface ContinuityWork {
  item_id: string; operation: string; state: "queued" | "prepared" | "consumed" | "returned" | "pending" | "held" | "rejected";
  intent_sha256: string; receipt_sha256: string | null; reconciliation_required: boolean;
  branch_id: string | null; destination_id: string | null; association: "verified" | "unavailable";
}
export interface ContinuityResult {
  outcome_id: string; execution_id: string; branch_id: string; ordinal: number; seen: boolean;
  observed_status: string; current_execution_status: string; needs_reconciliation: boolean;
  coordinator_accepted: boolean; scientific_agreement: "not_asserted";
}
export interface OwnerContinuity {
  schema: "onesesh-continuity/1" | "onesesh-continuity/2"; human_session_id: string; head: string; read_only: true;
  inputs: ContinuityInput[]; investigations: ContinuityInvestigation[];
  work: ContinuityWork[]; results: ContinuityResult[];
  unknowns: ("context_inspection" | "semantic_decisions" | "simultaneous_reasoning" | "queue_not_supplied")[];
}
export type ContinuityState = {phase: "ready"; value: OwnerContinuity} |
  {phase: "unavailable"; reason: "not_supplied" | "invalid_or_conflicting"};
export interface ContinuityIdentity {human_session_id: string; head: string}

const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const id = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_.:/-]{1,256}$/.test(value);
const hash = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const integer = (value: unknown, minimum = 0, maximum = Number.MAX_SAFE_INTEGER): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
const boolean = (value: unknown): value is boolean => typeof value === "boolean";
const status = (value: unknown): value is string => typeof value === "string" &&
  ["queued", "dispatching", "running", "completed", "failed", "refused", "uncertain", "cancelled_unsent"].includes(value);
function requireValue(condition: unknown): asserts condition {
  if (!condition) throw new Error("Continuity does not match the selected owner snapshot. Refresh before using this read.");
}
function rows(value: unknown): Record<string, unknown>[] {
  requireValue(Array.isArray(value) && value.length <= 4096 && value.every(object));
  return value;
}
function unique(values: string[]) { requireValue(new Set(values).size === values.length); }

export function parseOwnerContinuity(raw: unknown, expected: ContinuityIdentity): OwnerContinuity {
  requireValue(id(expected.human_session_id) && hash(expected.head));
  requireValue(object(raw) && typeof raw.schema === "string" && ["onesesh-continuity/1", "onesesh-continuity/2"].includes(raw.schema) && raw.read_only === true &&
    raw.human_session_id === expected.human_session_id && raw.head === expected.head);
  const investigations = rows(raw.investigations).map((row): ContinuityInvestigation => {
    requireValue(id(row.branch_id) && typeof row.mode === "string" && ["Exploration", "Planning", "Execution"].includes(row.mode) &&
      integer(row.mode_version) && row.decisions === "not_instrumented");
    let plan: JsonObject | null = null;
    if (row.plan_availability === "none") requireValue(row.plan_digest === null && row.accepted_plan === null && row.mode !== "Execution");
    else {
      requireValue(row.plan_availability === "verified" && hash(row.plan_digest));
      validateHumanPlan(row.accepted_plan);
      // The backend verifies the original canonical digest. Do not manufacture
      // an independent Python canonical-JSON proof with JSON.stringify here.
      plan = JSON.parse(JSON.stringify(row.accepted_plan)) as JsonObject;
    }
    return {branch_id: row.branch_id, mode: row.mode as HumanMode, mode_version: row.mode_version,
      plan_digest: row.plan_digest as string | null, accepted_plan: plan,
      plan_availability: row.plan_availability as "none" | "verified", decisions: "not_instrumented"};
  });
  unique(investigations.map((row) => row.branch_id));
  const branches = new Set(investigations.map((row) => row.branch_id));
  const inputs = rows(raw.inputs).map((row, index, all): ContinuityInput => {
    requireValue(id(row.message_id) && integer(row.ordinal, 1) && integer(row.event_seq, 1) &&
      hash(row.event_hash) && hash(row.text_sha256) && integer(row.text_bytes, 1, 65536) &&
      (row.branch_id === null || id(row.branch_id) && branches.has(row.branch_id)) &&
      (!index || Number(all[index - 1].ordinal) < row.ordinal && Number(all[index - 1].event_seq) < row.event_seq));
    let admission: ContinuityInput["admission"] = null;
    if (row.admission !== null) {
      requireValue(object(row.admission) && id(row.admission.item_id) && row.admission.status === "pending" && row.branch_id !== null);
      admission = {item_id: row.admission.item_id, status: "pending"};
    }
    let destination: ContinuityInput["destination"] = null;
    if (row.destination !== null) {
      const d = row.destination;
      requireValue(object(d) && id(d.session_id) && id(d.route_name) && integer(d.version, 1));
      const role = typeof d.purpose === "string" && ["discussion", "worker"].includes(d.purpose);
      if (raw.schema === "onesesh-continuity/2") {
        requireValue(d.assembly_membership === "current" ? role :
          d.assembly_membership === "outside_current_assembly" && d.purpose === null);
      } else requireValue(role && d.assembly_membership === undefined);
      destination = {session_id: d.session_id, route_name: d.route_name,
        purpose: d.purpose as "discussion" | "worker" | null, version: d.version,
        ...(raw.schema === "onesesh-continuity/2" ? {assembly_membership:
          d.assembly_membership as "current" | "outside_current_assembly"} : {})};
    }
    let binding: ContinuityInput["binding"] = null;
    if (row.binding !== null) {
      const b = row.binding;
      requireValue(object(b) && hash(b.request_sha256) && id(b.execution_id) && id(b.attempt_id) &&
        integer(b.destination_version, 1) && destination && b.destination_version <= destination.version);
      binding = {request_sha256: b.request_sha256, execution_id: b.execution_id, attempt_id: b.attempt_id, destination_version: b.destination_version};
    }
    let acknowledgement: ContinuityInput["acknowledgement"] = null;
    if (row.acknowledgement !== null) {
      const a = row.acknowledgement;
      requireValue(object(a) && id(a.outcome_id) && binding && a.execution_id === binding.execution_id &&
        a.attempt_id === binding.attempt_id && typeof a.provider_status === "string" && ["completed", "refused"].includes(a.provider_status));
      acknowledgement = {outcome_id: a.outcome_id, execution_id: binding.execution_id, attempt_id: binding.attempt_id,
        provider_status: a.provider_status as "completed" | "refused"};
    }
    const validity = row.delivery_validity;
    requireValue(typeof validity === "string" && ["not_admitted", "pending", "request_bound", "verified_consumed", "retained_ack_unverified"].includes(validity));
    requireValue(validity === "not_admitted" ? !admission && !destination && !binding && !acknowledgement : admission);
    if (validity === "pending") requireValue(!binding && !acknowledgement);
    if (validity === "request_bound") requireValue(destination && binding && !acknowledgement);
    if (validity === "verified_consumed") requireValue(destination && binding && acknowledgement);
    if (validity === "retained_ack_unverified") requireValue(acknowledgement || !binding);
    return {message_id: row.message_id, ordinal: row.ordinal, branch_id: row.branch_id as string | null,
      event_seq: row.event_seq, event_hash: row.event_hash, text_sha256: row.text_sha256, text_bytes: row.text_bytes,
      admission, destination, binding, acknowledgement, delivery_validity: validity as ContinuityInput["delivery_validity"]};
  });
  unique(inputs.map((row) => row.message_id)); unique(inputs.map((row) => row.event_hash));
  unique(inputs.flatMap((row) => row.admission ? [row.admission.item_id] : []));
  // Every destination is today's state at this one head, not its state at the
  // message's original send time. Repeated references must agree. This checks
  // consistency only; it does not independently authenticate assembly roles.
  const destinations = new Map<string, NonNullable<ContinuityInput["destination"]>>();
  for (const {destination} of inputs) if (destination) {
    const prior = destinations.get(destination.session_id);
    requireValue(!prior || prior.assembly_membership === destination.assembly_membership &&
      prior.purpose === destination.purpose && prior.route_name === destination.route_name &&
      prior.version === destination.version);
    destinations.set(destination.session_id, destination);
  }
  const work = rows(raw.work).map((row): ContinuityWork => {
    requireValue(id(row.item_id) && typeof row.operation === "string" && /^[a-z][a-z0-9_]{0,79}$/.test(row.operation) &&
      typeof row.state === "string" && ["queued", "prepared", "consumed", "returned", "pending", "held", "rejected"].includes(row.state) &&
      hash(row.intent_sha256) && (row.receipt_sha256 === null || hash(row.receipt_sha256)) && boolean(row.reconciliation_required));
    requireValue(row.reconciliation_required === ["consumed", "held"].includes(String(row.state)));
    requireValue(["queued", "prepared", "consumed"].includes(String(row.state)) ? row.receipt_sha256 === null : hash(row.receipt_sha256));
    requireValue(row.association === "verified" ? id(row.branch_id) && branches.has(row.branch_id) && id(row.destination_id) :
      row.association === "unavailable" && row.branch_id === null && row.destination_id === null);
    return {item_id: row.item_id, operation: row.operation, state: row.state as ContinuityWork["state"],
      intent_sha256: row.intent_sha256, receipt_sha256: row.receipt_sha256 as string | null,
      reconciliation_required: row.reconciliation_required, branch_id: row.branch_id as string | null,
      destination_id: row.destination_id as string | null, association: row.association as ContinuityWork["association"]};
  });
  unique(work.map((row) => row.item_id));
  const results = rows(raw.results).map((row, index): ContinuityResult => {
    requireValue(id(row.outcome_id) && id(row.execution_id) && id(row.branch_id) && branches.has(row.branch_id) &&
      row.ordinal === index + 1 && boolean(row.seen) && status(row.observed_status) && status(row.current_execution_status) &&
      boolean(row.needs_reconciliation) && boolean(row.coordinator_accepted) && row.scientific_agreement === "not_asserted");
    return {outcome_id: row.outcome_id, execution_id: row.execution_id, branch_id: row.branch_id, ordinal: index + 1, seen: row.seen,
      observed_status: row.observed_status, current_execution_status: row.current_execution_status,
      needs_reconciliation: row.needs_reconciliation, coordinator_accepted: row.coordinator_accepted, scientific_agreement: "not_asserted"};
  });
  unique(results.map((row) => row.outcome_id));
  const requiredUnknowns = ["context_inspection", "semantic_decisions", "simultaneous_reasoning"], unknowns = raw.unknowns;
  requireValue(Array.isArray(unknowns) && unknowns.length <= 4 &&
    unknowns.every((item) => typeof item === "string" && [...requiredUnknowns, "queue_not_supplied"].includes(item)) &&
    requiredUnknowns.every((item) => unknowns.includes(item)));
  unique(unknowns as string[]);
  requireValue(!unknowns.includes("queue_not_supplied") || work.length === 0);
  const result: OwnerContinuity = {schema: raw.schema as OwnerContinuity["schema"], human_session_id: expected.human_session_id, head: expected.head, read_only: true,
    inputs, investigations, work, results, unknowns: [...unknowns] as OwnerContinuity["unknowns"]};
  requireValue(new TextEncoder().encode(JSON.stringify(result)).length <= 4 * 1024 * 1024);
  return result;
}

export function continuityState(raw: unknown, expected: ContinuityIdentity): ContinuityState {
  if (raw === undefined || raw === null) return {phase: "unavailable", reason: "not_supplied"};
  try { return {phase: "ready", value: parseOwnerContinuity(raw, expected)}; }
  catch { return {phase: "unavailable", reason: "invalid_or_conflicting"}; }
}

export function exactReservation(value: unknown): string {
  if (!integer(value)) return "Not supplied";
  const nano = BigInt(value), whole = nano / 1_000_000_000n;
  const fraction = (nano % 1_000_000_000n).toString().padStart(9, "0").replace(/0+$/, "");
  return `$${whole}${fraction ? `.${fraction}` : ".00"}`;
}

export function custodyLabels(input: ContinuityInput): readonly [string, string, string, string] {
  return ["Stored in owner history", input.admission ? "Inbox admission recorded" : "No inbox admission recorded",
    input.binding ? "Exact request bound" : input.destination ? "Destination retained; request not bound" : "No destination retained",
    input.delivery_validity === "verified_consumed" ? "Verified request consumption" :
      input.delivery_validity === "retained_ack_unverified" ? "Retained delivery metadata is not currently verified" : "No verified request consumption"];
}

export const workStateLabels: Record<ContinuityWork["state"], string> = {
  queued: "Queued operation", prepared: "Prepared operation", consumed: "Invocation consumed; return not recorded",
  returned: "Operation returned", pending: "Pending result", held: "Held for reconciliation", rejected: "Operation rejected",
};
