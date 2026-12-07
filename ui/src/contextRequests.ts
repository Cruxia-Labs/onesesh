import type { ReplyTimeline } from "./visibleReplies.ts";

/** Request identities come only from an already verified owner reply timeline.
 * Focus is deliberately not an argument. No prompt/continuation is copied.
 */
export interface ContextRequest {
  key: string;
  execution_id: string;
  attempt_id: string;
  request_sha256: string;
  branch_id: string;
  investigator_id: string;
  event_seq: number;
  source: "pending" | "reply" | "prepared";
  submission_event_hash?: string;
}

export function contextRequests(timeline: ReplyTimeline | undefined): ContextRequest[] {
  if (!timeline?.available) return [];
  const requests = new Map<string, ContextRequest>();
  function retain(value: Omit<ContextRequest, "key">) {
    const key = JSON.stringify([value.execution_id, value.attempt_id, value.request_sha256]);
    const previous = requests.get(key);
    if (previous && (previous.branch_id !== value.branch_id || previous.investigator_id !== value.investigator_id)) {
      throw new Error("Request context ownership is inconsistent. Refresh the snapshot.");
    }
    if (!previous || value.event_seq > previous.event_seq) requests.set(key, {key, ...value});
  }
  for (const value of timeline.pending) retain({execution_id: value.execution_id,
    attempt_id: value.attempt_id, request_sha256: value.request_sha256,
    branch_id: value.branch_id, investigator_id: value.investigator_id,
    event_seq: value.claim_event_seq, source: "pending"});
  for (const value of timeline.prepared ?? []) retain({execution_id: value.execution_id,
    attempt_id: value.attempt_id, request_sha256: value.request_sha256,
    branch_id: value.branch_id, investigator_id: value.investigator_id,
    event_seq: value.submission_event_seq, submission_event_hash: value.submission_event_hash, source: "prepared"});
  for (const entry of timeline.entries) if (entry.kind === "reply") {
    const value = entry.reply;
    retain({execution_id: value.execution_id, attempt_id: value.attempt_id,
      request_sha256: value.request_sha256, branch_id: value.branch_id,
      investigator_id: value.investigator_id, event_seq: entry.event_seq, source: "reply"});
  }
  return [...requests.values()].sort((a,b) => a.event_seq-b.event_seq || a.key.localeCompare(b.key));
}
