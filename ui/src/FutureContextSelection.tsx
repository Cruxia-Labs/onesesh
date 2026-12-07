import { useId, useState } from "react";
import type { ContextItem } from "./requestContext.ts";
import { selectionPayload, type FutureSelection, type SelectionCommand } from "./futureContextSelection.ts";
import type { JsonObject } from "./types.ts";
import "./FutureContextSelection.css";

/** Current choices never mutate the historical request displayed above. */
export function FutureContextSelection({value, items, available, busy, onReview}: {
  value: FutureSelection; items: ContextItem[]; available: boolean; busy: boolean;
  onReview: (type: SelectionCommand, payload: JsonObject) => void;
}) {
  const label = useId();
  const selected = value.pending ?? value.effective;
  const [pins, setPins] = useState(selected?.pins ?? []);
  const [excludes, setExcludes] = useState(selected?.excludes ?? []);
  const [error, setError] = useState("");
  const evidence = items.filter(item => item.kind === "evidence");
  // Existing choices absent from this historical inventory are retained, not
  // silently pruned. No free-form artifact or private body input exists here.
  const hiddenChoices = [...pins, ...excludes].filter(sha => !evidence.some(item => item.source_sha256 === sha));
  const locked = busy || !available || value.selection_revision >= 256;
  const edited = JSON.stringify(pins) !== JSON.stringify(selected?.pins ?? []) ||
    JSON.stringify(excludes) !== JSON.stringify(selected?.excludes ?? []);
  function choose(sha: string, choice: string) {
    setPins(old => [...old.filter(x => x !== sha), ...(choice === "pin" ? [sha] : [])].sort());
    setExcludes(old => [...old.filter(x => x !== sha), ...(choice === "exclude" ? [sha] : [])].sort());
    setError("");
  }
  function review(apply: boolean) {
    if (locked) return;
    setError("");
    try {
      onReview(apply ? "human_context_selection_apply" : "human_context_selection",
        selectionPayload(value, apply ? undefined : {pins, excludes}));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "This choice could not be prepared. Nothing was sent.");
    }
  }
  return <section className="future-context" aria-labelledby={label}>
    <h3 id={label}>Future optional evidence</h3>
    <p>Current discussion: {value.session_id}. Session version {value.session_version}; choice revision {value.selection_revision}.</p>
    <p>These choices affect a future optional supplement, not the request above. Messages, protocol and tool history stay intact.
      Excluding evidence does not erase prior exposure or revoke permission.</p>
    {!available && <p role="status">The service has not advertised the coordinator-bound selection receipt contract. Choices cannot be sent.</p>}
    {busy && <p role="status">Another command needs completion or receipt reconciliation before a new choice.</p>}
    <p>{value.effective ? `Applied choice ${value.effective.revision} is retained.` : "No optional choice has been applied."}</p>
    {value.pending && <p role="status">Choice {value.pending.revision} is saved pending a compatible boundary.
      It has not been applied. An explicit application is required.</p>}
    <p>{value.boundary.compatible ? "Ready boundary observed at this snapshot; the service rechecks it when you send." :
      "Application is held at this snapshot. You can save a pending choice while work is in flight."}</p>
    {!value.boundary.compatible && <p>Conversation: {value.boundary.conversation.outcome}.
      Pending provider: {value.boundary.conversation.pending_provider ? "yes" : "no"}.
      Pending tools: {value.boundary.conversation.pending_tools ? "yes" : "no"}.
      Unresolved protocol obligations: {value.boundary.obligations.length}. This is not a financial-settlement or cancellation claim.</p>}
    {value.boundary.obligations.length > 0 && <details><summary>Held request identities</summary>
      <ul>{value.boundary.obligations.map(row => <li key={row.attempt_id}>
        {row.execution_id} / {row.attempt_id}: {row.execution_status}; attempt {row.attempt_status};
        reconciliation {row.needs_reconciliation ? "required" : "not flagged"}.
      </li>)}</ul>
    </details>}
    <fieldset disabled={locked}>
      <legend>Optional evidence choices</legend>
      <p>Options come from this retained request’s permitted evidence inventory, not a complete current catalog.
        The service rechecks current permission and full-size bounds before saving or applying.</p>
      {!evidence.length && <p>No typed evidence options are available in this request inventory.</p>}
      <ul>{evidence.map(item => <li key={item.id}>
        <label htmlFor={`${label}-${item.id}`}>Permitted evidence <span className="onesesh-reference">{item.source_sha256}</span></label>
        <select id={`${label}-${item.id}`} value={pins.includes(item.source_sha256) ? "pin" : excludes.includes(item.source_sha256) ? "exclude" : "ordinary"}
          onChange={event => choose(item.source_sha256, event.target.value)}>
          <option value="ordinary">No optional preference</option>
          <option value="pin">Pin full evidence in future supplement</option>
          <option value="exclude">Exclude from future supplement only</option>
        </select>
        {item.selection?.locked_history_occurrence && <p>Already present in this request’s locked history; an exclusion does not remove it.</p>}
      </li>)}</ul>
      {hiddenChoices.length > 0 && <p>{hiddenChoices.length} retained choice identities are outside this historical inventory.
        They remain unchanged in this draft; the service will validate them.</p>}
      <div className="future-context-actions">
        <button type="button" onClick={() => review(false)}>
          {value.boundary.compatible ? "Review future choice" : "Review pending choice"}
        </button>
        {value.pending && <button type="button" disabled={!value.boundary.compatible || edited} onClick={() => review(true)}>
          Review application of saved choice
        </button>}
        {edited && <button type="button" onClick={() => {
          setPins(selected?.pins ?? []); setExcludes(selected?.excludes ?? []); setError("");
        }}>Discard unsent edits</button>}
      </div>
      {edited && <p>Your edits are not saved. Review them or discard them before applying an existing saved choice.</p>}
    </fieldset>
    {value.selection_revision >= 256 && <p>The retained choice limit is reached; no further command is offered.</p>}
    <p className="onesesh-note">Review does not send. Use the existing command review to send once or check its receipt.
      A missing receipt remains unknown; refresh and reconnect never resend or apply a choice.</p>
    {error && <p role="alert">{error}</p>}
  </section>;
}
