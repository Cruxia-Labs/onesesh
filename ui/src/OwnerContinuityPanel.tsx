import { useId } from "react";
import { custodyLabels, exactReservation, workStateLabels, type ContinuityState, type ContinuityWork } from "./ownerContinuity.ts";
import "./OwnerContinuityPanel.css";

export interface OwnerContinuityPanelProps {
  state: ContinuityState;
  /** Labels/focus must come from the separately validated owner snapshot. No commands here. */
  branchLabels?: Readonly<Record<string, string>>;
  focusBranchId?: string | null;
}

function WorkList({work}: {work: ContinuityWork[]}) {
  return <ul className="continuity-work">{work.map((item) => <li key={item.item_id}>
    <p className={item.reconciliation_required ? "continuity-caution" : undefined}>{workStateLabels[item.state]}</p>
    <p>{item.operation.replaceAll("_", " ")}</p>
    {item.reconciliation_required && <p className="continuity-note">Reconciliation is required. This read does not retry the operation.</p>}
    <details><summary>Operation identity</summary><dl className="continuity-facts">
      <dt>Queue item</dt><dd>{item.item_id}</dd><dt>Destination</dt><dd>{item.destination_id ?? "Association unavailable"}</dd>
      <dt>Intent</dt><dd>{item.intent_sha256}</dd><dt>Return receipt</dt><dd>{item.receipt_sha256 ?? "Not recorded"}</dd>
    </dl></details>
  </li>)}</ul>;
}

/** Pure presentation. Intentionally has no fetch, command, navigation or acknowledgement callback. */
export function OwnerContinuityPanel({state, branchLabels = {}, focusBranchId}: OwnerContinuityPanelProps) {
  const id = useId();
  const label = (branch: string | null) => branch === null ? "No investigation associated" : branchLabels[branch] || branch;
  if (state.phase === "unavailable") return <section className="owner-continuity" aria-labelledby={`${id}-title`}>
    <h2 id={`${id}-title`}>Between investigations</h2>
    <p role={state.reason === "invalid_or_conflicting" ? "alert" : undefined}>
      {state.reason === "not_supplied" ? "Continuity was not supplied. Input delivery, work and accepted plans are unknown." :
        "Continuity could not be matched to this owner snapshot. Refresh before using this read."}</p>
    <p className="continuity-note">No state was changed, repaired or resent.</p>
  </section>;
  const data = state.value;
  const unassociated = data.work.filter((item) => item.association === "unavailable");
  const queueUnknown = data.unknowns.includes("queue_not_supplied");
  const unseen = data.results.filter((item) => !item.seen);
  return <section className="owner-continuity" aria-labelledby={`${id}-title`}>
    <header className="continuity-header"><div><h2 id={`${id}-title`}>Between investigations</h2>
      <p>What was stored, what reached a request, and what still needs attention.</p></div>
      <p className="continuity-read-only">Read-only observation</p></header>
    <p className="continuity-note">{focusBranchId === undefined ? "Current attention is not supplied." : `Current attention: ${label(focusBranchId)}`}
      <br />Focus does not change execution mode or stop work.</p>
    <div className="continuity-columns">
      <section aria-labelledby={`${id}-inputs`}>
        <h3 id={`${id}-inputs`}>Message custody</h3>
        <p className="continuity-note">Storage, inbox admission, request binding and consumption are different facts. Consumption does not assert comprehension or agreement.</p>
        {!data.inputs.length ? <p>No owner messages recorded in this observation.</p> :
          <ol className="continuity-inputs">{data.inputs.map((input) => {
            const stages = custodyLabels(input);
            return <li key={input.message_id}>
              <div className="continuity-row-heading"><h4>Message {input.ordinal}</h4><span>{label(input.branch_id)}</span></div>
              <dl className="continuity-custody"><dt>Storage</dt><dd>{stages[0]}</dd>
                <dt>Admission</dt><dd>{stages[1]}</dd><dt>Destination / request</dt><dd>{stages[2]}</dd>
                <dt>Consumption</dt><dd className={input.delivery_validity === "retained_ack_unverified" ? "continuity-caution" : undefined}>{stages[3]}</dd></dl>
              {input.destination && <p className="continuity-note">{input.destination.assembly_membership === "outside_current_assembly" ? "Retained destination outside current operating roster" : input.destination.purpose === "worker" ? "Worker" : "Discussion"}: {input.destination.session_id}; route {input.destination.route_name}.</p>}
              {input.acknowledgement?.provider_status === "refused" && <p className="continuity-caution">The retained provider outcome was refused. Consumption is not successful completion.</p>}
              <details><summary>Message and delivery references</summary><dl className="continuity-facts">
                <dt>Message</dt><dd>{input.message_id}</dd><dt>Creation event</dt><dd>{input.event_seq} / {input.event_hash}</dd>
                <dt>Stored text</dt><dd>{input.text_bytes.toLocaleString()} UTF-8 bytes; {input.text_sha256}</dd>
                <dt>Inbox item</dt><dd>{input.admission?.item_id ?? "Not admitted"}</dd>
                <dt>Destination version</dt><dd>{input.destination?.version ?? "Not retained"}</dd>
                <dt>Bound version</dt><dd>{input.binding?.destination_version ?? "Not bound"}</dd>
                <dt>Request</dt><dd>{input.binding?.request_sha256 ?? "Not bound"}</dd>
                <dt>Execution / attempt</dt><dd>{input.binding ? `${input.binding.execution_id} / ${input.binding.attempt_id}` : "Not bound"}</dd>
                <dt>Retained ACK outcome</dt><dd>{input.acknowledgement?.outcome_id ?? "Not projected"}</dd>
              </dl></details>
            </li>;
          })}</ol>}
      </section>
      <section aria-labelledby={`${id}-investigations`}>
        <h3 id={`${id}-investigations`}>Investigation return view</h3>
        <p className="continuity-note">Accepted plan contents are separate from their identity. New decisions and exact prepared context are not instrumented by this projection.</p>
        {!data.investigations.length && <p>No owner-associated investigations recorded.</p>}
        {data.investigations.map((investigation) => {
          const plan = investigation.accepted_plan;
          const work = data.work.filter((item) => item.association === "verified" && item.branch_id === investigation.branch_id);
          const unread = unseen.filter((item) => item.branch_id === investigation.branch_id).length;
          return <article className="continuity-investigation" key={investigation.branch_id}>
            <div className="continuity-row-heading"><h4>{label(investigation.branch_id)}</h4>
              {focusBranchId === investigation.branch_id && <span className="continuity-attention">Current attention</span>}</div>
            <p>{investigation.mode}; mode version {investigation.mode_version}. {unread} result {unread === 1 ? "arrival" : "arrivals"} not yet seen.</p>
            {plan ? <div className="continuity-plan"><h5>Recorded accepted plan</h5><p className="continuity-reading">{String(plan.objective)}</p>
              <p>Resources: {(plan.resources as string[]).join(", ")}. Maximum reservation per execution: {exactReservation(plan.max_reservation_nano_usd)}.</p>
              <details><summary>Complete accepted plan fields and identity</summary>
                <p className="continuity-note">Verified by the original service against the retained plan digest. This display does not independently prove its canonical encoding or grant new authority.</p>
                <p className="continuity-reference">Digest {investigation.plan_digest}</p>
                <pre tabIndex={0} aria-label="Complete accepted plan fields">{JSON.stringify(plan, null, 2)}</pre>
              </details></div> : <p className="continuity-note">No accepted plan is recorded. This is not an implicit execution plan.</p>}
            <h5>Associated queue operations</h5>
            {queueUnknown ? <p className="continuity-note">Queue observation not supplied. Work is unknown.</p> : work.length ? <WorkList work={work} /> :
              <p className="continuity-note">No explicitly associated queue operations in this read. This does not prove that no work exists.</p>}
          </article>;
        })}
      </section>
    </div>
    {unassociated.length > 0 && <section className="continuity-unassociated" aria-labelledby={`${id}-unassociated`}>
      <h3 id={`${id}-unassociated`}>Operations without a verified investigation association</h3>
      <p className="continuity-note">Dependencies were not resolved by this read. These operations are not assigned to the current focus.</p>
      <WorkList work={unassociated} /></section>}
    <section className="continuity-results" aria-labelledby={`${id}-results`}>
      <h3 id={`${id}-results`}>Result arrivals across investigations</h3>
      <p className="continuity-note">{unseen.length} not yet seen. Reading this list does not mark results seen. Arrival and coordinator acceptance are not scientific agreement or complete output delivery.</p>
      {!data.results.length ? <p>No result arrivals recorded in this observation.</p> : <ul>{data.results.map((result) => <li key={result.outcome_id}>
        <div className="continuity-row-heading"><h4>{label(result.branch_id)}</h4><span>{result.seen ? "Seen" : "Not yet seen"}</span></div>
        <p>Observed {result.observed_status}; current execution {result.current_execution_status}. Coordinator {result.coordinator_accepted ? "accepted" : "has not accepted"} this outcome.</p>
        {result.needs_reconciliation && <p className="continuity-caution">Current reconciliation is required; historical acceptance is not an uncontested present result.</p>}
        <details><summary>Result identity</summary><dl className="continuity-facts"><dt>Outcome</dt><dd>{result.outcome_id}</dd>
          <dt>Execution</dt><dd>{result.execution_id}</dd></dl></details>
      </li>)}</ul>}
    </section>
    <footer className="continuity-footer"><p className="continuity-note">Queue states describe operation custody, not scientific completion or simultaneous reasoning. No automatic acknowledgement, retry or repair is available here.</p>
      <p className="continuity-reference">Owner {data.human_session_id}. Read at revision {data.head}.</p></footer>
  </section>;
}
