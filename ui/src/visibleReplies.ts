import type { HumanSnapshot, InvestigationView } from "./onesesh.ts";

export type ReplyOrigin = {kind: "assembly_investigator"; configuration_sha256: string} | {
  kind: "finite_director"; root_sha256: string; batch_id: string; submission_sha256: string; claim_sha256: string;
  initial_source: {session_id: string; message_id: string; branch_id: string; ordinal: number; text_sha256: string};
};
export interface VisibleReply {
  event_seq: number; event_hash: string; human_session_id: string;
  investigator_id: string; branch_id: string; purpose: string; route: string;
  execution_id: string; attempt_id: string; outcome_id: string;
  request_sha256: string; response_artifact_sha256: string | null; response_sha256: string | null;
  observed_status: string; normalized_status: string; current_execution_status: string;
  needs_reconciliation: boolean; text: string | null; text_sha256: string | null;
  text_size_bytes: number | null; text_omission: null | "snapshot_text_budget" | "unverified_or_uncertain";
  origin?: ReplyOrigin;
}
export interface PendingReply {
  investigator_id: string; branch_id: string; execution_id: string; attempt_id: string;
  request_sha256: string; claim_event_seq: number; status: string; needs_reconciliation: boolean;
  origin?: ReplyOrigin;
}
/** Schema4 only: submission proof, never a claim, dispatch or reply. */
export interface PreparedDirectorRequest {
  investigator_id: string; branch_id: string; execution_id: string; attempt_id: string;
  request_sha256: string; submission_event_seq: number; submission_event_hash: string;
  status: "queued"; attempt_status: "queued"; needs_reconciliation: false;
  text_available: false; dispatch_asserted: false;
  origin: {kind: "finite_director_prepared"; root_sha256: string; batch_id: string;
    submission_sha256: string;
    initial_source: {session_id: string; message_id: string; branch_id: string; ordinal: number; text_sha256: string}};
}
export type ConversationEntry =
  | {kind: "owner"; event_seq: number; event_hash: string; message: HumanSnapshot["messages"][number]}
  | {kind: "reply"; event_seq: number; reply: VisibleReply};
export type ReplyTimeline = {available: false; reason: string} | {
  available: true; head: string; entries: ConversationEntry[]; pending: PendingReply[]; excluded: number;
  prepared?: PreparedDirectorRequest[]; prepared_coverage?: "owned_finite_director_only";
};
export interface CompleteReply {text: string; head: string; snapshot_head: string; outcome_id: string}
const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const hash = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const integer = (value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): value is number => Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= max;
const label = (value: unknown): value is string => typeof value === "string" && value.length > 0 && value.length <= 256 && !/[\u0000-\u001f\u007f]/.test(value);
const id = (value: unknown): value is string => label(value) && /^[A-Za-z0-9_.:-]+$/.test(value);
const MAX_TEXT = 16 * 1024 * 1024;
function require(value: unknown): asserts value { if (!value) throw new Error("Invalid reply provenance"); }
function exactKeys(value: unknown, keys: string[]): asserts value is Record<string, unknown> {
  require(object(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
}
/** Closed unavailable-section contract, never a verified empty reply inventory. */
export function unavailableReplySection(value: unknown, owner: string, head: string): boolean {
  return object(value) && Object.keys(value).length === 12 && value.schema_version === 3 &&
    value.availability === "unavailable" && value.human_session_id === owner && value.head === head &&
    value.read_only === true && value.reason === "validation_failed_or_uncertain" &&
    value.text_available === false && value.accessor_available === false && value.resend_authorized === false &&
    value.complete_delivery_asserted === false && value.scientific_agreement === "not_asserted" &&
    Array.isArray(value.human_message_events);
}
function textBytes(text: string): Uint8Array {
  // TextEncoder would silently replace lone surrogates; never hash a changed text.
  require(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(text));
  return new TextEncoder().encode(text);
}
export async function textDigest(text: string): Promise<string> {
  const result = await crypto.subtle.digest("SHA-256", textBytes(text));
  return Array.from(new Uint8Array(result), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function verifyText(text: unknown, sha: unknown, size: unknown): Promise<string> {
  require(typeof text === "string" && hash(sha) && integer(size, 0, MAX_TEXT));
  require(textBytes(text).byteLength === size && await textDigest(text) === sha);
  return text;
}
function origin(value: unknown, owner: string, branch: unknown): ReplyOrigin {
  require(object(value));
  if (value.kind === "assembly_investigator") {
    require(Object.keys(value).length === 2 && hash(value.configuration_sha256));
    return {kind: value.kind, configuration_sha256: value.configuration_sha256};
  }
  require(value.kind === "finite_director" && Object.keys(value).length === 6 &&
    ["root_sha256", "submission_sha256", "claim_sha256"].every((key) => hash(value[key])) && id(value.batch_id));
  const s = value.initial_source;
  require(object(s) && Object.keys(s).length === 5 && s.session_id === owner && id(s.message_id) &&
    s.branch_id === branch && id(s.branch_id) && integer(s.ordinal, 1) && hash(s.text_sha256));
  return {kind: value.kind, root_sha256: value.root_sha256 as string, batch_id: value.batch_id,
    submission_sha256: value.submission_sha256 as string, claim_sha256: value.claim_sha256 as string,
    initial_source: {session_id: owner, message_id: s.message_id, branch_id: s.branch_id, ordinal: s.ordinal, text_sha256: s.text_sha256}};
}
function identity(value: Record<string, unknown>, owner: string, version = 1): Omit<VisibleReply, "text" | "text_sha256" | "text_size_bytes" | "text_omission"> {
  const uncertain = value.observed_status === "uncertain" || version === 2 && value.normalized_status === "uncertain" && value.needs_reconciliation === true;
  require(integer(value.event_seq, 1) && hash(value.event_hash) && value.human_session_id === owner &&
    ["investigator_id", "branch_id", "execution_id", "attempt_id", "outcome_id"].every((key) => id(value[key])) &&
    label(value.purpose) && label(value.route) && hash(value.request_sha256) &&
    (hash(value.response_artifact_sha256) || value.observed_status === "uncertain" && value.response_artifact_sha256 === null) &&
    (uncertain ? value.response_sha256 === null : hash(value.response_sha256)) &&
    ["observed_status", "normalized_status", "current_execution_status"].every((key) => label(value[key])) &&
    typeof value.needs_reconciliation === "boolean");
  // Whitelist construction, never spread a service object containing private fields.
  return {event_seq: value.event_seq, event_hash: value.event_hash, human_session_id: owner,
    investigator_id: value.investigator_id as string, branch_id: value.branch_id as string,
    execution_id: value.execution_id as string, attempt_id: value.attempt_id as string, outcome_id: value.outcome_id as string,
    route: value.route, purpose: value.purpose, request_sha256: value.request_sha256,
    response_artifact_sha256: value.response_artifact_sha256 as string | null, response_sha256: value.response_sha256 as string | null,
    observed_status: value.observed_status as string, normalized_status: value.normalized_status as string,
    current_execution_status: value.current_execution_status as string, needs_reconciliation: value.needs_reconciliation,
    ...(version === 2 ? {origin: origin(value.origin, owner, value.branch_id)} : {})};
}

/** A complete proof map is required: no ordinal/global-sequence comparison or focus inference. */
export async function visibleRepliesProjection(raw: unknown, session: HumanSnapshot, investigations: InvestigationView[]): Promise<ReplyTimeline> {
  const unavailable = {available: false as const, reason: "Replies unavailable: exact owner-message and reply event proofs are not supplied. Showing retained owner messages only."};
  if (!object(raw) || raw.human_replies === undefined || raw.human_replies === null) return unavailable;
  try {
    const value = raw.human_replies;
    const unavailableSection = unavailableReplySection(value, session.session_id, session.head);
    require(object(value) && ([1, 2, 4].includes(value.schema_version as number) || unavailableSection) && value.human_session_id === session.session_id &&
      value.head === session.head && hash(value.head) && value.read_only === true &&
      value.complete_delivery_asserted === false && value.scientific_agreement === "not_asserted" &&
      (unavailableSection || integer(value.excluded_nonassembly_observations) && Array.isArray(value.replies) && value.replies.length <= 256 &&
      Array.isArray(value.pending) && value.pending.length <= 16));
    if (value.schema_version === 4) {
      exactKeys(value, ["schema_version", "human_session_id", "head", "read_only", "replies", "pending",
        "human_message_events", "excluded_nonassembly_observations", "complete_delivery_asserted", "scientific_agreement",
        "prepared", "prepared_coverage"]);
      require(value.prepared_coverage === "owned_finite_director_only" && Array.isArray(value.prepared) &&
        value.prepared.length <= 16 && Array.isArray(value.pending) && value.pending.length + value.prepared.length <= 16);
    }
    if (!Array.isArray(value.human_message_events)) return unavailable;
    const humanEvents = value.human_message_events;
    require(value.human_message_events.length <= 4096 && value.human_message_events.length === session.messages.length);
    const branches = new Set(investigations.map((branch) => branch.branch_id));
    const sequences = new Set<number>(), eventHashes = new Set<string>(), messageIds = new Set<string>(), outcomes = new Set<string>();
    const entries: ConversationEntry[] = [];
    const register = (seq: number, eventHash: string) => {
      require(!sequences.has(seq) && !eventHashes.has(eventHash)); sequences.add(seq); eventHashes.add(eventHash);
    };
    for (const proof of value.human_message_events) {
      require(object(proof) && id(proof.message_id) && !messageIds.has(proof.message_id) && integer(proof.event_seq, 1) && hash(proof.event_hash));
      const message = session.messages.find((item) => item.message_id === proof.message_id);
      require(message && proof.ordinal === message.ordinal && proof.branch_id === message.branch_id &&
        (message.branch_id === null || branches.has(message.branch_id)));
      require(integer(proof.text_bytes, 0, 65536));
      await verifyText(message.text, proof.text_sha256, proof.text_bytes);
      register(proof.event_seq, proof.event_hash); messageIds.add(proof.message_id);
      entries.push({kind: "owner", event_seq: proof.event_seq, event_hash: proof.event_hash,
        message: {message_id: message.message_id, text: message.text, branch_id: message.branch_id, ordinal: message.ordinal}});
    }
    // Original owner-message order must agree with its exact creation events.
    const owners = [...entries].sort((a, b) => a.event_seq - b.event_seq);
    require(owners.every((entry, index) => index === 0 || entry.kind === "owner" && owners[index - 1].kind === "owner" &&
      entry.message.ordinal > (owners[index - 1] as Extract<ConversationEntry, {kind: "owner"}>).message.ordinal));
    if (unavailableSection) return {available: false,
      reason: "Reply section unavailable: retained response history could not be validated or is uncertain. Owner messages and independently verified work remain available. No response text, retry or cancellation is asserted."};
    require(Array.isArray(value.replies) && Array.isArray(value.pending) && integer(value.excluded_nonassembly_observations));
    // Schema4 adds prepared submissions only. Existing received/claimed rows
    // still require every original schema2 origin and uncertainty predicate.
    const replyVersion = value.schema_version === 4 ? 2 : value.schema_version as number;
    let inlineBytes = 0;
    for (const item of value.replies) {
      require(object(item)); const base = identity(item, session.session_id, replyVersion);
      if (base.origin?.kind === "finite_director") {
        const anchor = base.origin.initial_source;
        const message = session.messages.find((m) => m.message_id === anchor.message_id);
        require(base.purpose === "director" && message && message.branch_id === anchor.branch_id &&
          message.ordinal === anchor.ordinal && await textDigest(message.text) === anchor.text_sha256);
      }
      require(branches.has(base.branch_id) && !outcomes.has(base.outcome_id)); outcomes.add(base.outcome_id);
      register(base.event_seq, base.event_hash);
      const uncertain = base.observed_status === "uncertain" || base.normalized_status === "uncertain";
      let text: string | null = null;
      if (item.text_omission === "unverified_or_uncertain") {
        require(uncertain && item.text === null && item.text_sha256 === null && item.text_size_bytes === null && item.complete_text_outcome_id === null);
      } else {
        require(!uncertain && hash(item.text_sha256) && integer(item.text_size_bytes, 0, MAX_TEXT));
        if (item.text_omission === null) {
          text = await verifyText(item.text, item.text_sha256, item.text_size_bytes);
          inlineBytes += item.text_size_bytes; require(inlineBytes <= 65536 && item.complete_text_outcome_id === undefined);
        } else require(item.text_omission === "snapshot_text_budget" && item.text === null && item.complete_text_outcome_id === base.outcome_id);
      }
      const reply: VisibleReply = {...base, text, text_sha256: item.text_sha256 as string | null,
        text_size_bytes: item.text_size_bytes as number | null, text_omission: item.text_omission as VisibleReply["text_omission"]};
      entries.push({kind: "reply", event_seq: base.event_seq, reply});
    }
    const pendingIds = new Set<string>();
    const pending: PendingReply[] = value.pending.map((item) => {
      require(object(item) && ["investigator_id", "branch_id", "execution_id", "attempt_id"].every((key) => id(item[key])) &&
        branches.has(item.branch_id as string) && hash(item.request_sha256) && integer(item.claim_event_seq, 1) &&
        label(item.status) && typeof item.needs_reconciliation === "boolean" && item.text_available === false && !pendingIds.has(item.execution_id as string));
      pendingIds.add(item.execution_id as string);
      const source = replyVersion === 2 ? origin(item.origin, session.session_id, item.branch_id) : undefined;
      if (source?.kind === "finite_director") {
        const anchor = source.initial_source, message = session.messages.find((m) => m.message_id === anchor.message_id);
        const event = humanEvents.find((p: Record<string, unknown>) => p.message_id === anchor.message_id);
        require(message && event && message.branch_id === anchor.branch_id && message.ordinal === anchor.ordinal && event.text_sha256 === anchor.text_sha256);
      }
      return {investigator_id: item.investigator_id as string, branch_id: item.branch_id as string,
        execution_id: item.execution_id as string, attempt_id: item.attempt_id as string, request_sha256: item.request_sha256,
        claim_event_seq: item.claim_event_seq, status: item.status, needs_reconciliation: item.needs_reconciliation,
        ...(source ? {origin: source} : {})};
    });
    const prepared: PreparedDirectorRequest[] = [];
    if (value.schema_version === 4) {
      const executions = new Set(pending.map(item => item.execution_id));
      const attempts = new Set(pending.map(item => item.attempt_id));
      for (const entry of entries) if (entry.kind === "reply") {
        executions.add(entry.reply.execution_id); attempts.add(entry.reply.attempt_id);
      }
      let previous = 0;
      require(Array.isArray(value.prepared));
      for (const item of value.prepared) {
        exactKeys(item, ["investigator_id", "branch_id", "execution_id", "attempt_id", "request_sha256",
          "submission_event_seq", "submission_event_hash", "status", "attempt_status", "needs_reconciliation",
          "text_available", "dispatch_asserted", "origin"]);
        require(["investigator_id", "branch_id", "execution_id", "attempt_id"].every(key => id(item[key])) &&
          branches.has(item.branch_id as string) && hash(item.request_sha256) && integer(item.submission_event_seq, 1) &&
          item.submission_event_seq > previous && hash(item.submission_event_hash) &&
          item.status === "queued" && item.attempt_status === "queued" && item.needs_reconciliation === false &&
          item.text_available === false && item.dispatch_asserted === false &&
          !executions.has(item.execution_id as string) && !attempts.has(item.attempt_id as string) &&
          !pending.some(row => row.claim_event_seq === item.submission_event_seq));
        const source = item.origin;
        exactKeys(source, ["kind", "root_sha256", "batch_id", "submission_sha256", "initial_source"]);
        require(source.kind === "finite_director_prepared" && hash(source.root_sha256) &&
          id(source.batch_id) && hash(source.submission_sha256));
        const anchor = source.initial_source;
        exactKeys(anchor, ["session_id", "message_id", "branch_id", "ordinal", "text_sha256"]);
        require(anchor.session_id === session.session_id && id(anchor.message_id) &&
          anchor.branch_id === item.branch_id && id(anchor.branch_id) && integer(anchor.ordinal, 1) && hash(anchor.text_sha256));
        const message = session.messages.find(row => row.message_id === anchor.message_id);
        const proof = humanEvents.find((row: Record<string, unknown>) => row.message_id === anchor.message_id);
        require(message && proof && message.branch_id === anchor.branch_id && message.ordinal === anchor.ordinal &&
          proof.text_sha256 === anchor.text_sha256 && proof.event_seq < item.submission_event_seq);
        register(item.submission_event_seq, item.submission_event_hash);
        previous = item.submission_event_seq;
        executions.add(item.execution_id as string); attempts.add(item.attempt_id as string);
        prepared.push({investigator_id: item.investigator_id as string, branch_id: item.branch_id as string,
          execution_id: item.execution_id as string, attempt_id: item.attempt_id as string, request_sha256: item.request_sha256,
          submission_event_seq: item.submission_event_seq, submission_event_hash: item.submission_event_hash,
          status: "queued", attempt_status: "queued", needs_reconciliation: false, text_available: false, dispatch_asserted: false,
          origin: {kind: "finite_director_prepared", root_sha256: source.root_sha256, batch_id: source.batch_id,
            submission_sha256: source.submission_sha256, initial_source: {session_id: session.session_id,
              message_id: anchor.message_id, branch_id: anchor.branch_id, ordinal: anchor.ordinal, text_sha256: anchor.text_sha256}}});
      }
    }
    return {available: true, head: value.head, entries: entries.sort((a, b) => a.event_seq - b.event_seq), pending,
      ...(value.schema_version === 4 ? {prepared, prepared_coverage: "owned_finite_director_only" as const} : {}),
      excluded: value.excluded_nonassembly_observations};
  } catch {
    return {available: false, reason: "Replies unavailable: timeline identity, ordering or text validation failed. Refresh the snapshot. Showing retained owner messages only."};
  }
}

/** A newer read is allowed only as a separately labelled observation of identical normalized content. */
export async function validateCompleteReply(value: unknown, expected: VisibleReply, snapshotHead: string): Promise<CompleteReply> {
  try {
    require(expected.text_omission === "snapshot_text_budget" && object(value) && value.schema_version === (expected.origin ? 2 : 1) &&
      value.read_only === true && value.complete_normalized_text === true && hash(value.head));
    const actual = identity(value, expected.human_session_id, expected.origin ? 2 : 1);
    for (const key of Object.keys(actual) as (keyof typeof actual)[])
      require(key === "origin" ? JSON.stringify(actual.origin) === JSON.stringify(expected.origin) : actual[key] === expected[key]);
    require(value.text_sha256 === expected.text_sha256 && value.text_size_bytes === expected.text_size_bytes);
    const text = await verifyText(value.text, value.text_sha256, value.text_size_bytes);
    return {text, head: value.head, snapshot_head: snapshotHead, outcome_id: expected.outcome_id};
  } catch {throw new Error("The normalized reply no longer matches its snapshot identity, status or text digest. Refresh the snapshot; no text was displayed.");}
}
