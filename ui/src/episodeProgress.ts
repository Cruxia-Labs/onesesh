import {conversationHash, conversationId, conversationInteger, conversationObject, requireConversation} from "./rustConversation.ts";

export const PROGRESS_LIMITATIONS = ["execution_pages_are_scoped_current_state",
  "unassociated_imported_and_administrative_obligations_not_projected", "artifact_bytes_not_reverified",
  "human_delivery_not_projected", "scientific_reviews_and_completion_not_projected"] as const;
export interface ProgressScope {generation: string; head: string; session: string; investigation: string}
export interface ProgressCursor {generation: string; head: string; after_execution_id: string}
export interface ProgressAttempt {
  id: string; status: string; settled: boolean; knownCost: string | null;
  unsentClosure?: string;
  collection: null | {entityKey: string; id: string; outcome: string; origin: string};
}
export interface ProgressExecution {
  id: string; version: number; resource: string; status: string; needsReconciliation: boolean; hardConflict: boolean;
  reservation: string; effectiveHold: string; settledSpend: string; hasOpenObligation: boolean;
  attempts: ProgressAttempt[]; recipient: {kind: string; investigatorId: string | null};
  pendingTraining?: {consumedResponses: number; allowance: number};
}
export type SelectedExecution = {id: string; status: "available"; value: ProgressExecution} |
  {id: string; status: "unavailable"; reason: "missing" | "unmatched"};
export interface EpisodeProgress extends ProgressScope {
  labPaused: boolean; coverage: "complete" | "page"; after: string | null; hasMore: boolean; nextCursor: ProgressCursor | null;
  executions: ProgressExecution[]; queue: {coverage: "complete" | "partial"; items: {id: string; status: string}[]};
}
export type ProgressState = {status: "unavailable"; reason: "not_supplied" | "invalid_or_conflicting"} |
  {status: "available"; value: EpisodeProgress};
const oneOf = (value: unknown, values: readonly string[]): value is string => typeof value === "string" && values.includes(value);
const money = (value: unknown): value is string => typeof value === "string" && /^(0|[1-9][0-9]{0,127})$/.test(value);
const nullableId = (value: unknown): value is string | null => value === null || conversationId(value);
function rows(value: unknown, maximum: number): Record<string, unknown>[] {
  requireConversation(Array.isArray(value) && value.length <= maximum);
  return value.map(conversationObject);
}
function unique(values: string[]) {requireConversation(new Set(values).size === values.length);}
const statuses = ["queued", "dispatching", "running", "uncertain", "completed", "failed", "refused", "cancelled_unsent"];
const attemptStatuses = ["queued", "dispatching", "start_consumed", "completed", "incomplete", "failed", "refused", "cancelled_unsent"];
const collectionKinds = {local: "local_collection", remote: "remote_tiny_collection", olmo: "olmo_stage_readback",
  fixture: "provider_collection", live_provider: "provider_collection"} as const;
const outcomes = ["completed", "failed", "refused", "incomplete", "uncertain"];

function progressExecution(row: Record<string, unknown>, investigation: string): ProgressExecution {
  requireConversation(conversationId(row.execution_id) && row.investigation_id === investigation && conversationInteger(row.version, 1) &&
    oneOf(row.resource_class, ["investigator", "cpu", "gpu"]) && oneOf(row.status, statuses) &&
    typeof row.needs_reconciliation === "boolean" && typeof row.hard_conflict === "boolean" && typeof row.has_open_obligation === "boolean" &&
    money(row.reservation_nano_usd) && money(row.effective_hold_nano_usd) && money(row.settled_spend_nano_usd));
  const attempts = rows(row.attempts, 64).map(attempt => {
    requireConversation(conversationId(attempt.attempt_id) && oneOf(attempt.status, attemptStatuses) && typeof attempt.settled === "boolean" &&
      (attempt.known_cost_nano_usd === null || money(attempt.known_cost_nano_usd)));
    let collection: ProgressAttempt["collection"] = null;
    let unsentClosure: string | undefined;
    if (attempt.status === "cancelled_unsent") {
      const closure = conversationObject(attempt.reconciliation);
      requireConversation(attempt.collection === null && closure.outcome === "cancelled_unsent" &&
        closure.verification === "retained_binding" && typeof closure.entity_key === "string" &&
        closure.entity_key.startsWith("provider_unsent:") && conversationId(closure.entity_key.slice("provider_unsent:".length)));
      unsentClosure = closure.entity_key;
    } else requireConversation(attempt.reconciliation === undefined);
    if (attempt.collection !== null) {
      const c = conversationObject(attempt.collection);
      requireConversation(conversationId(c.collection_id) && oneOf(c.outcome, outcomes) && c.verification === "retained_binding" &&
        oneOf(c.origin, Object.keys(collectionKinds)) && c.entity_key === `${collectionKinds[c.origin as keyof typeof collectionKinds]}:${c.collection_id}`);
      if (c.origin === "olmo") requireConversation(row.resource_class === "gpu" && c.outcome === "completed" && attempt.status === "completed");
      collection = {entityKey: c.entity_key, id: c.collection_id, outcome: c.outcome, origin: c.origin};
    }
    return {id: attempt.attempt_id, status: attempt.status, settled: attempt.settled, knownCost: attempt.known_cost_nano_usd,
      collection, ...(unsentClosure && {unsentClosure})} as ProgressAttempt;
  });
  unique(attempts.map(attempt => attempt.id));
  const recipient = conversationObject(row.recipient);
  requireConversation(oneOf(recipient.kind, ["investigator_request", "experiment_recipient", "unbound"]) && recipient.human_delivery === "not_projected" &&
    (recipient.kind === "unbound" ? recipient.investigator_id === undefined : conversationId(recipient.investigator_id)));
  let pendingTraining: ProgressExecution["pendingTraining"];
  if (row.pending_training !== undefined) {
    const pending = conversationObject(row.pending_training);
    requireConversation(row.resource_class === "investigator" && recipient.kind === "investigator_request" &&
      pending.reason === "investigator_response_allowance_exhausted" &&
      conversationInteger(pending.allowance, 1) && pending.consumed_responses === pending.allowance);
    pendingTraining = {consumedResponses: pending.consumed_responses, allowance: pending.allowance};
  }
  return {id: row.execution_id, version: row.version, resource: row.resource_class, status: row.status,
    needsReconciliation: row.needs_reconciliation, hardConflict: row.hard_conflict, hasOpenObligation: row.has_open_obligation,
    reservation: row.reservation_nano_usd, effectiveHold: row.effective_hold_nano_usd, settledSpend: row.settled_spend_nano_usd,
    attempts, recipient: {kind: recipient.kind, investigatorId: recipient.kind === "unbound" ? null : recipient.investigator_id as string},
    ...(pendingTraining && {pendingTraining})} as ProgressExecution;
}

function validLimitations(value: unknown) {
  return Array.isArray(value) && value.length === PROGRESS_LIMITATIONS.length &&
    value.every((item, index) => item === PROGRESS_LIMITATIONS[index]);
}

export function exactExecution(raw: unknown, scope: ProgressScope, id: string): ProgressExecution {
  const value = conversationObject(raw);
  requireConversation(conversationId(id) && value.schema === "episode-execution-progress/1" && value.read_only === true &&
    conversationId(value.generation) && value.generation === scope.generation && conversationHash(value.head) && value.head === scope.head &&
    value.session_id === scope.session && value.investigation_id === scope.investigation && validLimitations(value.limitations));
  const result = progressExecution(conversationObject(value.execution), scope.investigation);
  requireConversation(result.id === id);
  return result;
}

/** Optional current-state read. Never infer total obligations, authority or scientific completion. */
export function episodeProgress(raw: unknown, scope: ProgressScope, after: string | null = null): ProgressState {
  if (raw === undefined) return {status: "unavailable", reason: "not_supplied"};
  try {
    const value = conversationObject(raw), executions = conversationObject(value.executions), queue = conversationObject(value.queue);
    requireConversation(value.schema === "episode-progress/1" && value.read_only === true &&
      conversationId(value.generation) && value.generation === scope.generation && conversationHash(value.head) && value.head === scope.head &&
      value.session_id === scope.session && value.investigation_id === scope.investigation && typeof value.lab_paused === "boolean" &&
      validLimitations(value.limitations));
    requireConversation(executions.scope === "current_scientific_executions" && executions.limit === 32 &&
      oneOf(executions.coverage, ["complete", "page"]) && nullableId(executions.after) && executions.after === after &&
      typeof executions.has_more === "boolean" &&
      executions.coverage === (after === null && !executions.has_more ? "complete" : "page"));
    const items = rows(executions.items, 32).map(row => progressExecution(row, scope.investigation));
    unique(items.map(row => row.id));
    let nextCursor: ProgressCursor | null = null;
    if (executions.has_more) {
      const cursor = conversationObject(executions.next_cursor);
      requireConversation(items.length > 0 && cursor.generation === scope.generation && cursor.head === scope.head &&
        conversationId(cursor.after_execution_id) && cursor.after_execution_id === items.at(-1)!.id);
      nextCursor = {generation: cursor.generation, head: cursor.head, after_execution_id: cursor.after_execution_id};
    } else requireConversation(executions.next_cursor === null);
    requireConversation(queue.limit === 64 && oneOf(queue.coverage, ["complete", "partial"]));
    const queueItems = rows(queue.items, 64).map(row => {
      requireConversation(conversationId(row.item_id) && oneOf(row.status, ["queued", "prepared", "consumed", "returned", "held", "rejected"]));
      return {id: row.item_id, status: row.status};
    });
    unique(queueItems.map(row => row.id));
    return {status: "available", value: {...scope, labPaused: value.lab_paused, coverage: executions.coverage as "complete" | "page",
      after, hasMore: executions.has_more, nextCursor, executions: items, queue: {coverage: queue.coverage as "complete" | "partial", items: queueItems}}};
  } catch {return {status: "unavailable", reason: "invalid_or_conflicting"};}
}

export function appendEpisodeProgress(previous: EpisodeProgress, next: EpisodeProgress, retained: ProgressExecution[]): ProgressExecution[] {
  requireConversation(previous.hasMore && previous.nextCursor && next.after === previous.nextCursor.after_execution_id &&
    next.generation === previous.generation && next.head === previous.head && next.session === previous.session && next.investigation === previous.investigation &&
    next.labPaused === previous.labPaused && JSON.stringify(next.queue) === JSON.stringify(previous.queue),
    "The episode changed between pages. Refresh the episode before using its current work state.");
  const all = [...retained, ...next.executions]; unique(all.map(row => row.id)); return all;
}

/** Decimal strings remain exact beyond JavaScript's safe integer range. */
export function exactNanoUsd(value: string): string {
  requireConversation(money(value));
  const padded = value.padStart(10, "0"), fraction = padded.slice(-9).replace(/0+$/, "");
  return `$${padded.slice(0, -9)}${fraction ? `.${fraction}` : ""}`;
}
