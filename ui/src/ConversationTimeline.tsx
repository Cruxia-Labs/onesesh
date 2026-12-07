import { useEffect, useRef, useState } from "react";
import { ReadCoordinator, errorMessage } from "./api.ts";
import { branchLabel, orderedMessages, type HumanSnapshot, type InvestigationView } from "./onesesh.ts";
import type { CompleteReply, ReplyTimeline, VisibleReply } from "./visibleReplies.ts";
import type { RemoteState } from "./types.ts";

export type LoadCompleteReply = (reply: VisibleReply, signal: AbortSignal) => Promise<CompleteReply>;
function ReplyText({reply, head, load}: {reply: VisibleReply; head: string; load?: LoadCompleteReply}) {
  const request = useRef(new ReadCoordinator());
  const [full, setFull] = useState<RemoteState<CompleteReply>>({phase: "idle"});
  useEffect(() => () => request.current.cancel(), []);
  async function readFull() {
    if (!load || full.phase === "loading") return;
    setFull({phase: "loading"});
    try {
      const response = await request.current.run((signal) => load(reply, signal));
      if (response.current) setFull({phase: "ready", value: response.value});
    } catch (cause) {setFull({phase: "error", message: errorMessage(cause)});}
  }
  if (reply.text_omission === "unverified_or_uncertain") return <p className="onesesh-caution">Text unavailable: this observation is uncertain or unverified. No response text is asserted.</p>;
  if (reply.text !== null) return reply.text.length ? <p className="onesesh-reply-text">{reply.text}</p> : <p className="onesesh-note">The normalized response contains no visible text.</p>;
  return <div className="onesesh-complete-reply">
    <p className="onesesh-note">Complete normalized text ({reply.text_size_bytes?.toLocaleString()} bytes) is omitted from the snapshot's shared text budget. It was not truncated.</p>
    {full.phase === "ready" ? <>
      <p className="onesesh-note">Complete normalized text read at revision <span className="onesesh-reference">{full.value.head}</span>.
        {full.value.head !== head && " This is a separate read, not content from the selected snapshot revision. Immutable identity, status, digest and byte count match."}</p>
      <p className="onesesh-reply-text">{full.value.text || "The normalized response contains no visible text."}</p>
    </> : <button type="button" disabled={!load || full.phase === "loading"} onClick={() => void readFull()}>
      {full.phase === "loading" ? "Reading normalized text…" : "Read complete normalized text"}</button>}
    {full.phase === "error" && <p className="onesesh-caution" role="alert">{full.message}</p>}
  </div>;
}

export function ConversationTimeline({snapshot, investigations, timeline, load}: {
  snapshot: HumanSnapshot; investigations: InvestigationView[]; timeline?: ReplyTimeline; load?: LoadCompleteReply;
}) {
  const entries = timeline?.available ? timeline.entries : orderedMessages(snapshot).map((message) => ({kind: "owner" as const, message, event_seq: null, event_hash: null}));
  return <>
    {!timeline?.available ? <p className="onesesh-note">{timeline?.reason ?? "Replies unavailable: exact event proofs are not supplied. Showing retained owner messages only."}</p> :
      <p className="onesesh-note">Ordered by exact coordinator event sequence. Visible replies do not assert complete delivery, scientific agreement or continuing hidden state. Observations outside the supported provenance paths excluded: {timeline.excluded}.</p>}
    {!entries.length && <p className="onesesh-empty">No conversation entries retained in this snapshot.</p>}
    <ol className="onesesh-messages">{entries.map((entry) => entry.kind === "owner" ? <li key={`owner:${entry.message.message_id}`}>
      <div className="onesesh-message-meta"><strong>You</strong><span>{branchLabel(entry.message.branch_id, investigations)}</span></div>
      <p>{entry.message.text}</p><details><summary>Message reference</summary><p>{entry.message.message_id}</p><p>Owner ordinal {entry.message.ordinal}</p>
        {entry.event_seq !== null && <><p>Coordinator event {entry.event_seq}</p><p>{entry.event_hash}</p></>}</details>
    </li> : <li key={`reply:${entry.reply.outcome_id}`} className="onesesh-reply">
      <div className="onesesh-message-meta"><strong>{entry.reply.route}</strong><span>{branchLabel(entry.reply.branch_id, investigations)}</span></div>
      <p className="onesesh-note">Purpose: {entry.reply.purpose}. Investigator: {entry.reply.investigator_id}. Normalized outcome: {entry.reply.normalized_status}.</p>
      {(entry.reply.needs_reconciliation || entry.reply.normalized_status === "uncertain") && <p className="onesesh-caution">{entry.reply.needs_reconciliation ? "Current reconciliation is required. " : ""}Retained observation is not a scientific acceptance.</p>}
      <ReplyText key={`${snapshot.head}:${entry.reply.outcome_id}`} reply={entry.reply} head={snapshot.head} load={load} />
      <details><summary>Reply provenance</summary><dl className="onesesh-reply-refs">
        {entry.reply.origin && <><dt>Validated origin</dt><dd>{entry.reply.origin.kind === "finite_director" ? "Finite director" : "Assembly investigator"}</dd>
          {entry.reply.origin.kind === "finite_director" && <><dt>Initial source message</dt><dd>{entry.reply.origin.initial_source.message_id} (original anchor, not an inferred reply to the latest message)</dd>
            <dt>Finite batch / root</dt><dd>{entry.reply.origin.batch_id} / {entry.reply.origin.root_sha256}</dd></>}</>}
        <dt>Coordinator event</dt><dd>{entry.event_seq}</dd><dt>Event hash</dt><dd>{entry.reply.event_hash}</dd>
        <dt>Outcome</dt><dd>{entry.reply.outcome_id}</dd><dt>Execution / attempt</dt><dd>{entry.reply.execution_id} / {entry.reply.attempt_id}</dd>
        <dt>Observed / current status</dt><dd>{entry.reply.observed_status} / {entry.reply.current_execution_status}</dd>
        <dt>Request digest</dt><dd>{entry.reply.request_sha256}</dd><dt>Transport-envelope artifact digest</dt><dd>{entry.reply.response_artifact_sha256 ?? "Not received"}</dd>
        <dt>Verified response-body digest</dt><dd>{entry.reply.response_sha256 ?? "Not verified for this observation"}</dd>
        <dt>Normalized text digest</dt><dd>{entry.reply.text_sha256 ?? "Unavailable"}</dd><dt>Normalized text bytes</dt><dd>{entry.reply.text_size_bytes ?? "Unavailable"}</dd>
      </dl><p>No raw response, private continuation or model bytes are requested by this view.</p></details>
    </li>)}</ol>
    {timeline?.available && timeline.prepared !== undefined && <section className="onesesh-pending" aria-label="Prepared director requests">
      <h3>Prepared — not sent</h3>
      <p className="onesesh-note">Owned finite-director requests only. Preparation does not establish dispatch, provider acknowledgement or a response.</p>
      {!timeline.prepared.length ? <p>No prepared director requests in this snapshot.</p> :
        <ul>{timeline.prepared.map(item => <li key={item.execution_id}>
          <p>{item.investigator_id}: {branchLabel(item.branch_id, investigations)}. Prepared and queued; not sent.</p>
          <details><summary>Preparation reference</summary>
            <p>Submission event {item.submission_event_seq}</p><p>{item.submission_event_hash}</p>
            <p>Execution {item.execution_id}</p><p>Attempt {item.attempt_id}</p><p>Request {item.request_sha256}</p>
            <p>Initial source message {item.origin.initial_source.message_id}</p>
            <p>Finite batch / root {item.origin.batch_id} / {item.origin.root_sha256}</p>
          </details>
        </li>)}</ul>}
    </section>}
    {timeline?.available && timeline.pending.length > 0 && <section className="onesesh-pending" aria-label="Dispatched work awaiting a response">
      <h3>Awaiting response</h3><p className="onesesh-note">These are dispatch observations, not replies or delivery confirmations.</p>
      <ul>{timeline.pending.map((item) => <li key={item.execution_id}><p>{item.investigator_id}: {branchLabel(item.branch_id, investigations)}. Status: {item.status}.</p>
        {item.needs_reconciliation && <p className="onesesh-caution">Current reconciliation is required.</p>}
        <details><summary>Dispatch reference</summary><p>Claim event {item.claim_event_seq}</p><p>Execution {item.execution_id}</p><p>Attempt {item.attempt_id}</p><p>Request {item.request_sha256}</p></details>
      </li>)}</ul></section>}
  </>;
}
