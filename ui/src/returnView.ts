import { validateHumanPlan } from "./commands.ts";
import type { HumanMode } from "./commands.ts";
import type { ConversationProjection } from "./oneseshProjection.ts";
import type { JsonObject } from "./types.ts";

export interface ReturnEvent {
  event_seq: number; event_hash: string; human_ordinal: number; after_message_id: string | null;
}
export interface ReturnResult {
  outcome_id: string; execution_id: string; branch_id: string;
  arrival_event_seq: number; arrival_event_hash: string; seen: boolean;
  observed_status: string; current_execution_status: string;
  coordinator_accepted: boolean; needs_reconciliation: boolean;
  anomaly: boolean; acceptance_contested: boolean;
}
export interface ReturnCurrent {
  mode: HumanMode; mode_version: number; plan_digest: string | null; accepted_plan: JsonObject | null;
  unseen_results: ReturnResult[]; work_association: "not_projected";
}
export interface ReturnChanges {
  results: ReturnResult[];
  modes: {event_seq: number; event_hash: string; mode: HumanMode; mode_version: number; plan_digest: string | null}[];
  plans: {event_seq: number; event_hash: string; plan_digest: string; mode_version: number}[];
}
export interface ReturnObservation {
  schema: "onesesh-return/1"; human_session_id: string; head: string; read_only: true;
  availability: "available" | "unavailable" | "not_applicable";
  reason: null | "no_human_session" | "no_prior_departure" | "general_conversation";
  branch_id: string | null; question: {question_id: string; text: string} | null;
  interval: {departure: ReturnEvent; returned: ReturnEvent} | null;
  current: ReturnCurrent | null; changes: ReturnChanges | null;
  limitations: string[];
}
export type ReturnViewState = {phase: "ready"; value: ReturnObservation} |
  {phase: "unavailable"; reason: "not_supplied" | "invalid_or_conflicting"};

const LIMITATIONS = ["current_work_not_projected", "semantic_decisions_not_instrumented",
  "complete_delivery_not_established_by_arrival", "scientific_agreement_not_asserted"] as const;
const modes = {Exploration: "exploration", Planning: "planning", Execution: "execution"} as const;
const statuses = new Set(["queued", "dispatching", "running", "completed", "failed", "refused", "uncertain", "cancelled_unsent"]);
const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const id = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_.:/-]{1,256}$/.test(value);
const hash = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const integer = (value: unknown, minimum = 0): value is number => Number.isSafeInteger(value) && Number(value) >= minimum;
const nullableId = (value: unknown): value is string | null => value === null || id(value);
const nullableHash = (value: unknown): value is string | null => value === null || hash(value);
function need(value: unknown): asserts value {
  if (!value) throw new Error("Return observation does not match this owner snapshot");
}
function rows(value: unknown): Record<string, unknown>[] {
  need(Array.isArray(value) && value.length <= 4096 && value.every(object));
  return value;
}
function unique(values: (string | number)[]) { need(new Set(values).size === values.length); }
function mode(value: unknown): HumanMode {
  need(typeof value === "string" && Object.hasOwn(modes, value));
  return value as HumanMode;
}
function event(value: unknown): ReturnEvent {
  need(object(value) && integer(value.event_seq, 1) && hash(value.event_hash) &&
    integer(value.human_ordinal, 1) && nullableId(value.after_message_id));
  return {event_seq: value.event_seq, event_hash: value.event_hash,
    human_ordinal: value.human_ordinal, after_message_id: value.after_message_id};
}
function result(value: Record<string, unknown>, branch: string, conversation: ConversationProjection): ReturnResult {
  need(id(value.outcome_id) && id(value.execution_id) && value.branch_id === branch &&
    integer(value.arrival_event_seq, 1) && hash(value.arrival_event_hash) &&
    typeof value.observed_status === "string" && statuses.has(value.observed_status) &&
    typeof value.current_execution_status === "string" && statuses.has(value.current_execution_status));
  for (const key of ["seen", "coordinator_accepted", "needs_reconciliation", "anomaly", "acceptance_contested"])
    need(typeof value[key] === "boolean");
  need(value.acceptance_contested === (value.coordinator_accepted && value.needs_reconciliation));
  const arrival = conversation.results?.find((item) => item.outcome_id === value.outcome_id);
  need(arrival);
  for (const key of ["execution_id", "branch_id", "seen", "observed_status", "current_execution_status",
    "coordinator_accepted", "needs_reconciliation", "anomaly", "acceptance_contested"] as const)
    need(arrival[key] === value[key]);
  return {outcome_id: value.outcome_id, execution_id: value.execution_id, branch_id: branch,
    arrival_event_seq: value.arrival_event_seq, arrival_event_hash: value.arrival_event_hash,
    seen: value.seen as boolean, observed_status: value.observed_status, current_execution_status: value.current_execution_status,
    coordinator_accepted: value.coordinator_accepted as boolean, needs_reconciliation: value.needs_reconciliation as boolean,
    anomaly: value.anomaly as boolean, acceptance_contested: value.acceptance_contested as boolean};
}
function resultRows(value: unknown, branch: string, conversation: ConversationProjection) {
  const parsed = rows(value).map((row) => result(row, branch, conversation));
  unique(parsed.map((row) => row.outcome_id)); unique(parsed.map((row) => row.arrival_event_seq));
  unique(parsed.map((row) => row.arrival_event_hash));
  need(parsed.every((row, index) => !index || parsed[index - 1].arrival_event_seq < row.arrival_event_seq));
  return parsed;
}

/** Pure snapshot adapter. Support is separate from the existing strict read-model declaration.
 * Producer-authenticated event references are inspected, not independently proved by the UI.
 * No fetch, command, acknowledgement, local clock checkpoint or interpretation is initiated.
 */
export function returnViewProjection(raw: unknown, conversation: ConversationProjection | null): ReturnViewState {
  if (!object(raw) || raw.supported_return_read_models === undefined)
    return {phase: "unavailable", reason: "not_supplied"};
  try {
    const support = raw.supported_return_read_models, value = raw.human_return;
    need(object(support) && Object.keys(support).length === 2 && support.schema === "onesesh-return-support/1" &&
      support.human_return === "onesesh-return/1");
    need(raw.schema_version === 1 && raw.read_only === true && hash(raw.head) && object(value) &&
      value.schema === support.human_return && value.read_only === true && value.head === raw.head &&
      id(value.human_session_id) && nullableId(value.branch_id));
    need(Array.isArray(value.limitations) && value.limitations.length === LIMITATIONS.length &&
      value.limitations.every((item, index) => item === LIMITATIONS[index]));
    const base = {schema: "onesesh-return/1" as const, human_session_id: value.human_session_id,
      head: raw.head, read_only: true as const, limitations: [...LIMITATIONS]};
    if (value.reason === "no_human_session") {
      need(!conversation && (raw.human_session === null || raw.human_session === undefined) &&
        value.availability === "unavailable" && value.branch_id === null &&
        value.question === null && value.interval === null && value.current === null && value.changes === null &&
        value.human_session_id === raw.configured_human_session_id);
      return {phase: "ready", value: {...base, availability: "unavailable", reason: "no_human_session",
        branch_id: null, question: null, interval: null, current: null, changes: null}};
    }
    need(conversation && value.human_session_id === conversation.session.session_id &&
      raw.configured_human_session_id === conversation.session.session_id && raw.head === conversation.session.head &&
      value.branch_id === conversation.session.focus_branch_id);
    if (value.reason === "general_conversation") {
      need(value.availability === "not_applicable" && value.branch_id === null && value.question === null &&
        value.interval === null && value.current === null && value.changes === null);
      return {phase: "ready", value: {...base, availability: "not_applicable", reason: "general_conversation",
        branch_id: null, question: null, interval: null, current: null, changes: null}};
    }
    need(id(value.branch_id) && object(value.current));
    const branch = value.branch_id, branchView = conversation.investigations.find((item) => item.branch_id === branch);
    need(branchView && conversation.results !== null);
    let question: ReturnObservation["question"] = null;
    if (value.question !== null) {
      need(object(value.question) && id(value.question.question_id) && typeof value.question.text === "string" &&
        value.question.text.length > 0 && value.question.text.length <= 65536);
      question = {question_id: value.question.question_id, text: value.question.text};
    }
    const current = value.current, currentMode = mode(current.mode);
    need(integer(current.mode_version) && nullableHash(current.plan_digest) && current.work_association === "not_projected");
    const currentModeVersion = current.mode_version;
    let acceptedPlan: JsonObject | null = null;
    if (current.plan_digest === null) need(current.accepted_plan === null && currentMode !== "Execution");
    else {
      validateHumanPlan(current.accepted_plan);
      // Original service verifies the retained canonical digest. JSON copying
      // is a private-field boundary, not a second canonical-JSON proof.
      acceptedPlan = JSON.parse(JSON.stringify(current.accepted_plan)) as JsonObject;
    }
    if (branchView.mode !== undefined) need(branchView.mode === modes[currentMode]);
    if (branchView.mode_version !== undefined) need(branchView.mode_version === current.mode_version);
    if (branchView.plan_digest !== undefined) need(branchView.plan_digest === current.plan_digest);
    const unseen = resultRows(current.unseen_results, branch, conversation);
    need(unseen.every((row) => !row.seen));
    const expectedUnseen = conversation.results.filter((row) => row.branch_id === branch && !row.seen);
    need(unseen.length === expectedUnseen.length && expectedUnseen.every((row) => unseen.some((item) => item.outcome_id === row.outcome_id)));
    const projectedCurrent: ReturnCurrent = {mode: currentMode, mode_version: current.mode_version,
      plan_digest: current.plan_digest, accepted_plan: acceptedPlan, unseen_results: unseen, work_association: "not_projected"};
    const attentions = conversation.session.attention_events;
    const returnedAttention = attentions.filter((row) => row.to_branch_id === branch && row.from_branch_id !== branch).at(-1);
    const departureAttention = returnedAttention && attentions.filter((row) => row.from_branch_id === branch &&
      row.to_branch_id !== branch && row.ordinal < returnedAttention.ordinal).at(-1);
    if (value.reason === "no_prior_departure") {
      need(value.availability === "unavailable" && !departureAttention && value.interval === null && value.changes === null);
      return {phase: "ready", value: {...base, availability: "unavailable", reason: "no_prior_departure",
        branch_id: branch, question, interval: null, current: projectedCurrent, changes: null}};
    }
    need(value.reason === null && value.availability === "available" && object(value.interval) && object(value.changes) &&
      departureAttention && returnedAttention);
    const departure = event(value.interval.departure), returned = event(value.interval.returned);
    need(departure.human_ordinal === departureAttention.ordinal && departure.after_message_id === departureAttention.after_message_id &&
      returned.human_ordinal === returnedAttention.ordinal && returned.after_message_id === returnedAttention.after_message_id &&
      departure.event_seq < returned.event_seq && departure.event_hash !== returned.event_hash);
    const inside = (seq: number) => departure.event_seq < seq && seq < returned.event_seq;
    const changedResults = resultRows(value.changes.results, branch, conversation);
    need(changedResults.every((row) => inside(row.arrival_event_seq)));
    const unseenDuringAbsence = new Map(unseen.filter(row => inside(row.arrival_event_seq)).map(row => [row.outcome_id, row]));
    const newlyUnseen = changedResults.filter(row => !row.seen);
    need(newlyUnseen.length === unseenDuringAbsence.size);
    for (const row of newlyUnseen) {
      const currentRow = unseenDuringAbsence.get(row.outcome_id);
      need(currentRow && currentRow.arrival_event_seq === row.arrival_event_seq && currentRow.arrival_event_hash === row.arrival_event_hash);
    }
    const changedModes = rows(value.changes.modes).map((row) => {
      const recordedMode = mode(row.mode);
      need(integer(row.event_seq, 1) && hash(row.event_hash) && inside(row.event_seq) &&
        integer(row.mode_version) && row.mode_version <= currentModeVersion && nullableHash(row.plan_digest) &&
        (recordedMode !== "Execution" || row.plan_digest !== null));
      return {event_seq: row.event_seq, event_hash: row.event_hash, mode: recordedMode,
        mode_version: row.mode_version, plan_digest: row.plan_digest};
    });
    const changedPlans = rows(value.changes.plans).map((row) => {
      need(integer(row.event_seq, 1) && hash(row.event_hash) && inside(row.event_seq) && hash(row.plan_digest) &&
        integer(row.mode_version) && row.mode_version <= currentModeVersion);
      return {event_seq: row.event_seq, event_hash: row.event_hash, plan_digest: row.plan_digest, mode_version: row.mode_version};
    });
    for (const list of [changedModes, changedPlans]) {
      unique(list.map((row) => row.event_seq)); unique(list.map((row) => row.event_hash));
      need(list.every((row, index) => !index || list[index - 1].event_seq < row.event_seq));
    }
    const identities = new Map<number, string>(), sequences = new Map<string, number>();
    for (const row of [departure, returned, ...changedModes, ...changedPlans, ...changedResults.map((item) =>
      ({event_seq: item.arrival_event_seq, event_hash: item.arrival_event_hash}))]) {
      need(!identities.has(row.event_seq) || identities.get(row.event_seq) === row.event_hash);
      need(!sequences.has(row.event_hash) || sequences.get(row.event_hash) === row.event_seq);
      identities.set(row.event_seq, row.event_hash);
      sequences.set(row.event_hash, row.event_seq);
    }
    for (const accepted of changedPlans) {
      const simultaneous = changedModes.find((row) => row.event_seq === accepted.event_seq);
      if (simultaneous) need(simultaneous.plan_digest === accepted.plan_digest && simultaneous.mode_version === accepted.mode_version);
    }
    return {phase: "ready", value: {...base, availability: "available", reason: null,
      branch_id: branch, question, interval: {departure, returned}, current: projectedCurrent,
      changes: {results: changedResults, modes: changedModes, plans: changedPlans}}};
  } catch {
    return {phase: "unavailable", reason: "invalid_or_conflicting"};
  }
}
