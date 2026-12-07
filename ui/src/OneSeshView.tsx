import { useId, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { branchLabel } from "./onesesh";
import type { HumanSnapshot, InvestigationView, PaletteAnnotation, RequestContextView } from "./onesesh";
import "./OneSeshView.css";
import { HumanOperatingControls, type HumanOperatingProps } from "./HumanOperatingControls.tsx";
import { ConversationTimeline, type LoadCompleteReply } from "./ConversationTimeline.tsx";
import type { ReplyTimeline } from "./visibleReplies.ts";
import { InvestigationFocusRail } from "./InvestigationFocusRail.ts";

export interface OneSeshViewProps {
  snapshot: HumanSnapshot;
  investigations: InvestigationView[];
  palette?: PaletteAnnotation[];
  context?: RequestContextView;
  exactContext?: ReactNode;
  /** Parent owns durable commands, identity, pending receipts and errors. */
  onSubmitMessage?: (text: string, branchId: string | null) => void;
  onSelectInvestigation?: (branchId: string | null) => void;
  submissionPending?: boolean;
  commandError?: string;
  /** A connected parent keeps drafts across snapshot loading/unmounts. */
  draft?: string;
  onDraftChange?: (text: string) => void;
  operating?: Omit<HumanOperatingProps, "selected" | "pending">;
  timeline?: ReplyTimeline;
  loadCompleteReply?: LoadCompleteReply;
}

export function OneSeshView({ snapshot, investigations, palette, context, exactContext, onSubmitMessage,
  onSelectInvestigation, submissionPending = false, commandError,
  draft: suppliedDraft, onDraftChange, operating, timeline, loadCompleteReply }: OneSeshViewProps) {
  const [localDraft, setLocalDraft] = useState("");
  const draft = suppliedDraft ?? localDraft;
  const setDraft = onDraftChange ?? setLocalDraft;
  const id = useId();
  function submit(event: FormEvent) {
    event.preventDefault();
    if (onSubmitMessage && !submissionPending && draft.trim()) {
      // Retain the draft until the owner clears it; callback is not proof of durable acceptance.
      onSubmitMessage(draft, snapshot.focus_branch_id);
    }
  }
  return <section className="onesesh" aria-label="1sesh research conversation">
    <header className="onesesh-header"><h1>1sesh</h1><p>Conversation and ongoing work, held separately.</p></header>
    <InvestigationFocusRail focusBranchId={snapshot.focus_branch_id} investigations={investigations}
      onSelectInvestigation={onSelectInvestigation} pending={submissionPending} />
    <section className="onesesh-conversation" aria-labelledby={`${id}-conversation`}>
      <h2 id={`${id}-conversation`}>Conversation</h2>
      <p className="onesesh-note">Current focus: {branchLabel(snapshot.focus_branch_id, investigations)}</p>
      <ConversationTimeline snapshot={snapshot} investigations={investigations} timeline={timeline} load={loadCompleteReply} />
      <form onSubmit={submit} className="onesesh-composer">
        <label htmlFor={`${id}-draft`}>Continue the conversation</label>
        <textarea id={`${id}-draft`} rows={4} value={draft} onChange={(event) => setDraft(event.target.value)} disabled={!onSubmitMessage || submissionPending} />
        <div><button type="submit" disabled={!onSubmitMessage || submissionPending || !draft.trim()}>Send message</button>
          <button type="button" disabled={!draft || submissionPending} onClick={() => setDraft("")}>Clear draft</button></div>
        <p className="onesesh-note">{onSubmitMessage ? "Draft clears after verified storage. Sending is not proof of model delivery." : "Message submission is not connected. This snapshot is read-only."}</p>
        {commandError && <p role="alert">{commandError}</p>}
      </form>
      <details><summary>Attention history ({snapshot.attention_events.length})</summary>
        <ol>{[...snapshot.attention_events].sort((a, b) => a.ordinal - b.ordinal).map((event) => <li key={event.ordinal}>
          {branchLabel(event.from_branch_id, investigations)} to {branchLabel(event.to_branch_id, investigations)}; after {event.after_message_id ?? "session start"}
        </li>)}</ol>
      </details>
      {operating && <HumanOperatingControls key={snapshot.focus_branch_id ?? "no-focus"}
        {...operating} pending={submissionPending}
        selected={investigations.find((item) => item.branch_id === snapshot.focus_branch_id)} />}
    </section>
    <aside className="onesesh-context" aria-label="Context surfaces">
      <section><h2>Conversational palette</h2><p className="onesesh-note">Topic interpretations, not neural attention or authority. Color does not encode confidence.</p>
        {!palette?.length ? <p className="onesesh-empty">No topic interpretation yet.</p> : <ul className="onesesh-palette">{palette.map((item, index) => <li key={item.id} className={`onesesh-mineral-${index % 4}`}>
          <strong>{item.label}</strong><details><summary>Interpretation sources</summary><p>Version {item.annotation_version}</p><ul>{item.source_message_ids.map((source) => <li key={source}>{source}</li>)}</ul></details>
        </li>)}</ul>}
      </section>
      {exactContext ?? <section><h2>Exact context inspector</h2>
        {!context ? <p className="onesesh-empty">No prepared request supplied. Context coverage is unknown.</p> : <>
          <p className="onesesh-reference">Request {context.request_id}</p><p>{context.coverage_note}</p>
          {!context.items.length && <p>No context items supplied for this request; this is not proof of an empty prompt.</p>}
          <ul className="onesesh-context-items">{context.items.map((item) => <li key={item.id}>
            <strong>{item.label}</strong><p>{item.category.replaceAll("_", " ")} / {item.disposition}</p>
            <p className="onesesh-reference">Source: {item.source_ref}</p>
            <p>{item.measured_bytes === undefined ? "Size not measured" : `${item.measured_bytes.toLocaleString()} bytes`}</p>
            {item.omission_reason && <p>Omission: {item.omission_reason}</p>}
          </li>)}</ul>
        </>}
      </section>}
    </aside>
    <footer className="onesesh-footer">Snapshot version {snapshot.version}. Session {snapshot.session_id}. Head {snapshot.head}.</footer>
  </section>;
}
