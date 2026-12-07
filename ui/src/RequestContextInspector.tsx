import { useId } from "react";
import type { ContextRequest } from "./contextRequests.ts";
import type { ContextInspection } from "./requestContext.ts";

export interface RequestContextInspectorProps {
  supported: boolean;
  requests: ContextRequest[];
  selected: string;
  inspection: ContextInspection;
  onSelect: (key: string) => void;
  futureControls?: React.ReactNode;
}

export function RequestContextInspector({supported, requests, selected, inspection, onSelect, futureControls}: RequestContextInspectorProps) {
  const label = useId();
  const value = inspection.phase === "ready" ? inspection.value : null;
  return <section aria-label="Exact request context">
    <h2>Exact context inspector</h2>
    <p className="onesesh-note">Inspect a retained request. Changing this selection does not change focus or execution.</p>
    {!supported ? <p>This runtime does not expose retained request context. Coverage is unknown.</p> : <>
      <label htmlFor={label}>Model request</label>
      <select id={label} value={selected} onChange={event => onSelect(event.target.value)}>
        <option value="">Choose a request</option>
        {requests.map(item => <option key={item.key} value={item.key}>
          {item.source === "prepared" ? "Prepared — not sent: " : ""}{item.investigator_id} / {item.attempt_id} / {item.source === "prepared" ? "submission" : "event"} {item.event_seq}
        </option>)}
      </select>
      {!requests.length && <p>No verified request references are available in this snapshot.</p>}
      {inspection.phase === "loading" && <p role="status">Reading retained request context…</p>}
      {inspection.phase === "error" && <p role="alert">{inspection.message}</p>}
      {value?.availability === "unavailable" && <p>No context manifest was retained for this request. Coverage and acknowledgement remain unknown.</p>}
      {value?.availability === "available" && <>
        <p>{value.request_bytes?.toLocaleString()} request bytes. Private protocol material is not displayed; this is not the complete prompt.</p>
        <p>Provider acknowledgement: {value.delivery.state === "request_acknowledged" ? "Retained for this exact request" :
          value.delivery.state === "prepared" ? "Not established by preparation" : "Unknown"}. This does not establish model attention or use.</p>
        <p className="onesesh-note">Available means permitted in the recorded scope. Included means found in this request.
          {value.schema === "request-context/2" ? " Historical context is read-only; future choices are separate. Source-body access is not connected." :
            " Selection controls and source-body access are not connected in this release."}</p>
        {value.schema === "request-context/2" && <p>Selection support for this historical request: {value.selection_supported ? "supported follow-up" :
          value.selection_not_supported_reason?.replaceAll("_", " ")}.
          This does not determine current future-choice availability.</p>}
        {!value.items.length && <p>No permitted typed sources were recorded. This is not proof of an empty prompt.</p>}
        <ul className="onesesh-context-items">{value.items.map(item => <li key={item.id}>
          <strong>{item.label}</strong>
          <p>Available: yes. Included: {item.selected ? "yes" : "no — not in this request"}.</p>
          <p>{item.source_bytes.toLocaleString()} source bytes; {item.occurrences.length} recorded occurrences.</p>
          {item.selection && <p>At preparation: pinned {item.selection.pinned ? "yes" : "no"};
            excluded from optional supplement {item.selection.excluded_from_optional_supplement ? "yes" : "no"};
            locked history occurrence {item.selection.locked_history_occurrence ? "yes" : "no"}. Prior exposure is not revoked.</p>}
          <details><summary>Source and placement</summary>
            <p className="onesesh-reference">SHA-256: {item.source_sha256}</p>
            <pre>{JSON.stringify(item.source_ref, null, 2)}</pre>
            <ul>{item.occurrences.map((occurrence,index) => <li key={index}>
              Message {occurrence.message_index}; {JSON.stringify(occurrence.content_path)}; {occurrence.json_value_bytes} JSON value bytes
            </li>)}</ul>
            <p>Occurrence sizes are not additive prompt contributions.</p>
          </details>
        </li>)}</ul>
        <details><summary>Request binding</summary><dl>
          <dt>Request SHA-256</dt><dd className="onesesh-reference">{value.request_sha256}</dd>
          <dt>Execution / attempt</dt><dd>{value.execution_id} / {value.attempt_id}</dd>
          <dt>Manifest SHA-256</dt><dd className="onesesh-reference">{value.manifest_sha256}</dd>
          <dt>Preparation anchor</dt><dd className="onesesh-reference">{value.prepared_at_head}</dd>
          <dt>Observed snapshot</dt><dd className="onesesh-reference">{value.head}</dd>
        </dl></details>
      </>}
      {value?.schema === "request-context/2" && value.future_selection === null &&
        <p>No current future-choice state is supplied for this request. No choices are inferred from historical inclusion.</p>}
      {futureControls}
    </>}
  </section>;
}
