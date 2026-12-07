import { useId } from "react";
import type { ReturnEvent, ReturnResult, ReturnViewState } from "./returnView.ts";
import "./ReturnViewPanel.css";

function EventReference({event}: {event: ReturnEvent}) {
  return <dl className="return-view-sources">
    <dt>Coordinator event</dt><dd>{event.event_seq} / {event.event_hash}</dd>
    <dt>Attention ordinal</dt><dd>{event.human_ordinal}</dd>
    <dt>After message</dt><dd>{event.after_message_id ?? "Session start"}</dd>
  </dl>;
}

function ResultRow({result}: {result: ReturnResult}) {
  return <li className="return-view-row">
    <h4>Result arrival</h4>
    <p>Observed {result.observed_status.replaceAll("_", " ")}; current execution {result.current_execution_status.replaceAll("_", " ")}.</p>
    <p className="return-view-note">{result.seen ? "Marked seen" : "Not yet seen"}. Coordinator {result.coordinator_accepted ? "accepted" : "has not accepted"} this outcome.</p>
    {result.needs_reconciliation && <p className="return-view-caution">Reconciliation is required. This historical arrival is not an uncontested present result.</p>}
    {result.anomaly && <p className="return-view-caution">An anomaly is recorded for this result.</p>}
    <details><summary>Result sources</summary><dl className="return-view-sources">
      <dt>Outcome</dt><dd>{result.outcome_id}</dd><dt>Execution</dt><dd>{result.execution_id}</dd>
      <dt>Investigation</dt><dd>{result.branch_id}</dd>
      <dt>Arrival event</dt><dd>{result.arrival_event_seq} / {result.arrival_event_hash}</dd>
    </dl></details>
  </li>;
}

/** Pure presentation: no request, command, acknowledgement or focus callback. */
export function ReturnViewPanel({state, branchLabels = {}}: {
  state: ReturnViewState; branchLabels?: Readonly<Record<string, string>>;
}) {
  const id = useId();
  if (state.phase === "unavailable") return <section className="return-view" aria-labelledby={`${id}-title`}>
    <h2 id={`${id}-title`}>What changed while you were away</h2>
    <p role={state.reason === "invalid_or_conflicting" ? "alert" : undefined}>
      {state.reason === "not_supplied" ? "This lab has not supplied an event-bound return view. Changes while away are unknown." :
        "The return view could not be matched to this session and revision. Refresh before relying on it."}</p>
    <p className="return-view-note">Nothing was acknowledged, repaired, resent or changed by this read.</p>
  </section>;
  const value = state.value, current = value.current, changes = value.changes;
  const label = value.branch_id === null ? "General conversation" : branchLabels[value.branch_id] || value.branch_id;
  const empty = changes && !changes.results.length && !changes.modes.length && !changes.plans.length;
  return <section className="return-view" aria-labelledby={`${id}-title`}>
    <header className="return-view-heading"><h2 id={`${id}-title`}>What changed while you were away</h2>
      <p className="return-view-note">{label}. Read-only at this snapshot.</p></header>
    {value.question && <p className="return-view-question">{value.question.text}</p>}
    {value.reason === "no_human_session" && <p>No human session is recorded yet. A return interval is not available.</p>}
    {value.reason === "general_conversation" && <p>General conversation has no investigation return interval. Selecting it does not stop ongoing work.</p>}
    {value.reason === "no_prior_departure" && <p>No earlier departure and return are recorded for this investigation. Its current state is shown below, not a zero-change history.</p>}
    {value.interval && <>
      <div className="return-view-interval" aria-label="Explicit attention event interval">
        <p><span>Left this investigation</span><strong>Event {value.interval.departure.event_seq}</strong></p>
        <p><span>Returned</span><strong>Event {value.interval.returned.event_seq}</strong></p>
      </div>
      <details><summary>Departure and return sources</summary>
        <h3>Departure</h3><EventReference event={value.interval.departure} />
        <h3>Return</h3><EventReference event={value.interval.returned} />
        <p className="return-view-note">Changes use coordinator event order between these boundaries. Human ordinals and result-seen state are separate facts.</p>
      </details>
    </>}
    {changes && <section className="return-view-changes" aria-labelledby={`${id}-changes`}>
      <h3 id={`${id}-changes`}>New since leaving</h3>
      {empty ? <p>No result arrivals, mode changes or accepted-plan changes were recorded inside this return interval.</p> : <>
        {!!changes.results.length && <ul className="return-view-rows">{changes.results.map((result) => <ResultRow key={result.outcome_id} result={result} />)}</ul>}
        {!!changes.modes.length && <ul className="return-view-rows">{changes.modes.map((change) => <li className="return-view-row" key={change.event_seq}>
          <h4>Mode changed to {change.mode}</h4><p className="return-view-note">Recorded mode version {change.mode_version}. This view does not change execution authority.</p>
          <details><summary>Mode-change source</summary><dl className="return-view-sources">
            <dt>Event</dt><dd>{change.event_seq} / {change.event_hash}</dd>
            <dt>Plan at that event</dt><dd>{change.plan_digest ?? "No accepted plan"}</dd>
          </dl></details>
        </li>)}</ul>}
        {!!changes.plans.length && <ul className="return-view-rows">{changes.plans.map((change) => <li className="return-view-row" key={change.event_seq}>
          <h4>Accepted plan changed</h4><p className="return-view-note">Recorded mode version {change.mode_version}. Saving or reading a plan is not permission to execute.</p>
          <details><summary>Plan-change source</summary><dl className="return-view-sources">
            <dt>Event</dt><dd>{change.event_seq} / {change.event_hash}</dd><dt>Accepted plan digest</dt><dd>{change.plan_digest}</dd>
          </dl></details>
        </li>)}</ul>}
      </>}
      <p className="return-view-note">Arrival is not complete output delivery, scientific agreement or verification.</p>
    </section>}
    {current && <section className="return-view-current" aria-labelledby={`${id}-current`}>
      <h3 id={`${id}-current`}>Current state and obligations</h3>
      <p className="return-view-note">These are current facts, not changes proven inside the interval.</p>
      <p>Mode: {current.mode}; version {current.mode_version}.</p>
      {current.accepted_plan ? <div className="return-view-plan"><h4>Current accepted plan</h4>
        <p>{String(current.accepted_plan.objective)}</p>
        <details><summary>Complete current plan and identity</summary><p className="return-view-reference">{current.plan_digest}</p>
          <pre tabIndex={0} aria-label="Complete current accepted plan">{JSON.stringify(current.accepted_plan, null, 2)}</pre>
          <p className="return-view-note">The original service checks the retained plan. This display does not independently prove its canonical digest or grant authority.</p>
        </details></div> : <p>No accepted plan is recorded.</p>}
      <h4>Results not yet seen</h4>
      {!current.unseen_results.length ? <p>No unseen results are recorded for this investigation.</p> : <>
        <p className="return-view-note">These may have arrived before, during or after the time away. Reading does not mark them seen.</p>
        <ul className="return-view-rows">{current.unseen_results.map((result) => <ResultRow key={result.outcome_id} result={result} />)}</ul>
      </>}
      <p className="return-view-caution">Current work obligations are not projected by this return view. Use the separate background-work and message-custody views; an empty change list does not prove no work remains.</p>
    </section>}
    <details className="return-view-reference"><summary>Observation sources and limitations</summary><dl className="return-view-sources">
      <dt>Human session</dt><dd>{value.human_session_id ?? "Not recorded"}</dd>
      <dt>Investigation</dt><dd>{value.branch_id ?? "General conversation"}</dd>
      {value.question && <><dt>Question</dt><dd>{value.question.question_id}</dd></>}
      <dt>Snapshot head</dt><dd>{value.head}</dd>
    </dl><p>Semantic decisions are not instrumented. Topic changes, result arrivals and this read cannot alter modes, accepted plans, reservations or execution.</p></details>
  </section>;
}
