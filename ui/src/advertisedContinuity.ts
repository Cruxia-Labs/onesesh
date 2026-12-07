import { parseOwnerContinuity, type ContinuityState } from "./ownerContinuity.ts";
import type { ConversationProjection } from "./oneseshProjection.ts";
import {unavailableReplySection} from "./visibleReplies.ts";

const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
function requireMatch(condition: unknown): asserts condition {
  if (!condition) throw new Error("Conflicting continuity snapshot");
}

/** Pure156 snapshot adapter. Discovery grants no command, fetch or delivery authority. */
export function advertisedOwnerContinuity(raw: unknown, conversation: ConversationProjection | null): ContinuityState {
  if (!object(raw) || raw.supported_read_models === undefined) return {phase: "unavailable", reason: "not_supplied"};
  try {
    const support = raw.supported_read_models;
    requireMatch(object(support) && (support.schema === "onesesh-supported-read-models/1" &&
      typeof support.human_continuity === "string" && ["onesesh-continuity/1", "onesesh-continuity/2"].includes(support.human_continuity) && Object.keys(support).length === 2 ||
      support.schema === "onesesh-supported-read-models/2" && support.human_continuity === "onesesh-continuity/2" &&
      support.human_replies === "onesesh-visible-replies/2" && Object.keys(support).length === 3 ||
      support.schema === "onesesh-supported-read-models/3" && support.human_continuity === "onesesh-continuity/2" &&
      support.human_replies === "onesesh-reply-section/1" && Object.keys(support).length === 3 ||
      support.schema === "onesesh-supported-read-models/4" && support.human_continuity === "onesesh-continuity/2" &&
      support.human_replies === "onesesh-reply-section/2" && Object.keys(support).length === 3));
    requireMatch(conversation && raw.schema_version === 1 && raw.read_only === true &&
      raw.configured_human_session_id === conversation.session.session_id && raw.head === conversation.session.head);
    const session = conversation.session, source = raw.human_session, replies = raw.human_replies;
    requireMatch(object(source) && source.session_id === session.session_id && source.head === session.head &&
      object(replies) && (support.schema === "onesesh-supported-read-models/4" ? replies.schema_version === 4 ||
        unavailableReplySection(replies, session.session_id, session.head) :
        support.schema === "onesesh-supported-read-models/3" ? replies.schema_version === 2 ||
        unavailableReplySection(replies, session.session_id, session.head) :
        replies.schema_version === (support.schema === "onesesh-supported-read-models/2" ? 2 : 1)) && replies.read_only === true &&
      replies.human_session_id === session.session_id && replies.head === session.head);
    const value = parseOwnerContinuity(raw.human_continuity, {human_session_id: session.session_id, head: session.head});
    requireMatch(value.schema === support.human_continuity);

    // Join to the already validated owner timeline and the original creation
    // proof map. The producer authenticates these hashes; this adapter never
    // derives event identity from text, time, focus, or owner ordinals.
    const messages = new Map(session.messages.map((message) => [message.message_id, message]));
    requireMatch(messages.size === session.messages.length && value.inputs.length === messages.size &&
      Array.isArray(replies.human_message_events) && replies.human_message_events.length === messages.size);
    const proofs = new Map<string, Record<string, unknown>>();
    for (const proof of replies.human_message_events) {
      requireMatch(object(proof) && typeof proof.message_id === "string" && !proofs.has(proof.message_id));
      proofs.set(proof.message_id, proof);
    }
    for (const input of value.inputs) {
      const message = messages.get(input.message_id), proof = proofs.get(input.message_id);
      requireMatch(message && proof && message.ordinal === input.ordinal && message.branch_id === input.branch_id &&
        new TextEncoder().encode(message.text).length === input.text_bytes);
      for (const key of ["ordinal", "branch_id", "event_seq", "event_hash", "text_sha256", "text_bytes"] as const)
        requireMatch(proof[key] === input[key]);
    }

    const branches = new Map(conversation.investigations.map((branch) => [branch.branch_id, branch]));
    requireMatch(branches.size === conversation.investigations.length && conversation.results !== null);
    const owned = new Set<string>();
    const include = (branch: string | null) => { if (branch !== null) owned.add(branch); };
    session.messages.forEach((message) => include(message.branch_id));
    session.attention_events.forEach((event) => {include(event.from_branch_id); include(event.to_branch_id);});
    include(session.focus_branch_id);
    conversation.results.forEach((result) => include(result.branch_id));
    requireMatch(value.investigations.length === owned.size);
    const modeNames = {Exploration: "exploration", Planning: "planning", Execution: "execution"} as const;
    for (const investigation of value.investigations) {
      const branch = branches.get(investigation.branch_id);
      requireMatch(owned.has(investigation.branch_id) && branch && branch.mode === modeNames[investigation.mode] &&
        branch.mode_version === investigation.mode_version && branch.plan_digest === investigation.plan_digest);
    }

    const results = new Map(conversation.results.map((result) => [result.outcome_id, result]));
    requireMatch(results.size === conversation.results.length && value.results.length === results.size);
    for (const result of value.results) {
      const arrival = results.get(result.outcome_id);
      requireMatch(arrival);
      for (const key of ["execution_id", "branch_id", "ordinal", "seen", "observed_status", "current_execution_status",
        "needs_reconciliation", "coordinator_accepted"] as const) requireMatch(arrival[key] === result[key]);
    }
    return {phase: "ready", value};
  } catch {
    return {phase: "unavailable", reason: "invalid_or_conflicting"};
  }
}
