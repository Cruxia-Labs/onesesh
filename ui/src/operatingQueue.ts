/** Aggregate observation only; never merged with the conversation revision. */
export const queueStates = ["queued", "prepared", "consumed", "returned", "pending", "held", "rejected"] as const;
type QueueState = typeof queueStates[number];
export type OperatingQueue = { phase: "unknown"; reason: "absent" | "invalid" } | {
  phase: "observed"; ready: boolean; admissionsStopped: boolean; fatal: boolean;
  threadAlive: boolean; activeCalls: number; items: number; states: Partial<Record<QueueState, number>>;
};
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const count = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
export function operatingQueueProjection(snapshot: unknown): OperatingQueue {
  if (!object(snapshot) || snapshot.operating_queue === undefined) return {phase: "unknown", reason: "absent"};
  const q = snapshot.operating_queue;
  const invalid: OperatingQueue = {phase: "unknown", reason: "invalid"};
  if (!object(q) || q.read_only !== true || q.retry_authorized !== false || q.scientific_cycle_complete !== false ||
      !["ready", "admissions_stopped", "fatal", "thread_alive"].every(k => typeof q[k] === "boolean") ||
      !count(q.active_calls) || q.active_calls > 1 || !count(q.items) || !object(q.states)) return invalid;
  const states: Partial<Record<QueueState, number>> = {};
  let sum = 0;
  for (const [key, value] of Object.entries(q.states)) {
    if (!queueStates.includes(key as QueueState) || !count(value)) return invalid;
    sum += value;
    if (!Number.isSafeInteger(sum)) return invalid;
    states[key as QueueState] = value;
  }
  if (sum !== q.items) return invalid;
  return {phase: "observed", ready: q.ready as boolean, admissionsStopped: q.admissions_stopped as boolean,
    fatal: q.fatal as boolean, threadAlive: q.thread_alive as boolean, activeCalls: q.active_calls,
    items: q.items, states};
}
