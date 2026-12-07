import { useId, useState } from "react";
import { HUMAN_MODES, type HumanMode } from "./commands.ts";
import { planFromDraft, type HumanPlanDraft } from "./humanPlan.ts";
import { modeLabel, type InvestigationView, type ResultArrivalView } from "./onesesh.ts";
import type { JsonObject } from "./types.ts";

export type HumanOperatingCommand = "human_accept_plan" | "human_mode" | "human_result_seen";
export interface HumanOperatingProps {
  selected?: InvestigationView;
  results: ResultArrivalView[] | null;
  supported: HumanOperatingCommand[];
  pending: boolean;
  planDraft: HumanPlanDraft;
  onPlanDraftChange: (draft: HumanPlanDraft) => void;
  onReview: (type: HumanOperatingCommand, payload: JsonObject) => void;
}

export function HumanOperatingControls({selected, results, supported, pending, planDraft, onPlanDraftChange, onReview}: HumanOperatingProps) {
  const id = useId();
  const [requestedMode, setRequestedMode] = useState<HumanMode | "">("");
  const [error, setError] = useState<{type: HumanOperatingCommand; message: string} | null>(null);
  const ready = !!selected && selected.mode_version !== undefined && !pending;
  const canPlan = ready && supported.includes("human_accept_plan");
  const canMode = ready && supported.includes("human_mode");
  const arrivals = results?.filter((item) => item.branch_id === selected?.branch_id) ?? [];
  const change = (patch: Partial<HumanPlanDraft>) => onPlanDraftChange({...planDraft, ...patch});
  function review(type: HumanOperatingCommand, payload: JsonObject) {
    setError(null);
    try { onReview(type, payload); } catch (cause) { setError({type, message: cause instanceof Error ? cause.message : "Review could not be prepared."}); }
  }
  return <section className="onesesh-operating" aria-labelledby={`${id}-title`}>
    <h2 id={`${id}-title`}>Selected investigation</h2>
    {!selected ? <p>Select an investigation to review its operating decisions.</p> : <>
      <p><strong>{selected.label}</strong></p>
      <dl className="onesesh-mode-facts"><dt>Recorded mode</dt><dd>{modeLabel(selected.mode)}</dd>
        <dt>Mode version</dt><dd>{selected.mode_version ?? "Not supplied"}</dd>
        <dt>Accepted plan</dt><dd>{selected.plan_digest === undefined ? "Not supplied" : selected.plan_digest ?? "None recorded"}</dd></dl>
      <form className="onesesh-mode-form" onSubmit={(event) => { event.preventDefault();
        if (canMode && requestedMode) review("human_mode", {branch_id: selected.branch_id,
          mode: requestedMode, expected_version: selected.mode_version!}); }}>
        <label htmlFor={`${id}-mode`}>Choose mode</label>
        <select id={`${id}-mode`} value={requestedMode} disabled={!canMode}
          onChange={(event) => setRequestedMode(event.target.value as HumanMode | "")}>
          <option value="">Choose explicitly</option>{HUMAN_MODES.map((mode) =>
            <option key={mode} value={mode} disabled={mode === "Execution" && !selected.plan_digest}>{mode}</option>)}</select>
        <button type="submit" disabled={!canMode || !requestedMode}>Review mode change</button>
      </form>
      {error?.type === "human_mode" && <p className="onesesh-caution" role="alert">{error.message}</p>}
      <p className="onesesh-note">Mode is not inferred from focus or topic color. Execution requires an accepted plan and permits only separately qualified, bound work; changing mode does not dispatch a job or cancel work already running.</p>
      {!supported.includes("human_mode") && <p className="onesesh-note">This service does not advertise mode changes.</p>}
      {selected.mode_version === undefined && <p className="onesesh-note">The investigation version is unavailable. Refresh before reviewing plan or mode changes.</p>}
      <details className="onesesh-plan"><summary>Accept or replace a bounded plan</summary>
        <p className="onesesh-note">Saving this plan returns this investigation to Planning. It does not queue, bind or execute work. Existing plan content is not supplied here; this form creates a complete replacement, not a partial edit.</p>
        <form onSubmit={(event) => { event.preventDefault(); if (!canPlan) return;
          setError(null); try { review("human_accept_plan", {branch_id: selected.branch_id,
            expected_version: selected.mode_version!, plan: planFromDraft(planDraft)}); }
          catch (cause) { setError({type: "human_accept_plan", message: cause instanceof Error ? cause.message : "Plan could not be validated."}); } }}>
          <label htmlFor={`${id}-objective`}>Objective</label><textarea id={`${id}-objective`} rows={2} value={planDraft.objective}
            disabled={!canPlan} onChange={(event) => change({objective: event.target.value})} />
          <label htmlFor={`${id}-specs`}>Exact allowed specification IDs (one per line)</label>
          <textarea id={`${id}-specs`} rows={3} value={planDraft.specificationIds} disabled={!canPlan}
            onChange={(event) => change({specificationIds: event.target.value})} />
          <fieldset disabled={!canPlan}><legend>Permitted resources</legend>{["cpu", "gpu", "investigator"].map((resource) =>
            <label key={resource}><input type="checkbox" checked={planDraft.resources.includes(resource)} onChange={(event) =>
              change({resources: event.target.checked ? [...planDraft.resources, resource] : planDraft.resources.filter((value) => value !== resource)})} />{resource === "investigator" ? "Investigator" : resource.toUpperCase()}</label>)}</fieldset>
          <label htmlFor={`${id}-reservation`}>Maximum reservation per execution (USD)</label>
          <input id={`${id}-reservation`} inputMode="decimal" value={planDraft.reservationUsd} disabled={!canPlan}
            onChange={(event) => change({reservationUsd: event.target.value})} aria-describedby={`${id}-money-note`} />
          <p className="onesesh-note" id={`${id}-money-note`}>Exact amount, up to nine decimal places. This is a plan bound, not a new budget release.</p>
          <details><summary>Optional enrolled provider-turn bounds (version 2)</summary>
            <label htmlFor={`${id}-provider`}>Exact provider_turns JSON object</label>
            <textarea id={`${id}-provider`} rows={6} value={planDraft.providerTurns} disabled={!canPlan}
              onChange={(event) => change({providerTurns: event.target.value})} />
            <p className="onesesh-note">Use only an already reviewed scope, policy and release. Requires investigator resource, exact session/route/policy/release IDs and SHA-256 values, max_output_tokens, max_turns and max_total_reservation_nano_usd. No identities or authority are generated here. Without these bounds, at least one exact specification ID is required.</p>
          </details>
          <button type="submit" disabled={!canPlan}>Review accepted plan</button>
          {error?.type === "human_accept_plan" && <p className="onesesh-caution" role="alert">{error.message}</p>}
        </form>
        {!supported.includes("human_accept_plan") && <p className="onesesh-note">This service does not advertise plan acceptance.</p>}
      </details>
    </>}
    <section className="onesesh-arrivals" aria-labelledby={`${id}-results`}>
      <h2 id={`${id}-results`}>Result arrivals</h2>
      <p className="onesesh-note">Seen records your acknowledgement only. Arrival and coordinator acceptance do not establish scientific verification or agreement.</p>
      {results === null ? <p>Result inbox not supplied.</p> : !selected ? <p>Select an investigation to view its arrivals.</p> :
        !arrivals.length ? <p>No result arrivals for this investigation.</p> : <ol>{arrivals.map((item) => <li key={item.outcome_id}>
          <p><strong>{item.seen ? "Seen" : "Not yet seen"}.</strong> Observed {item.observed_status}; current execution {item.current_execution_status}.</p>
          <p>Coordinator {item.coordinator_accepted ? "accepted" : "has not accepted"} this outcome.</p>
          {(item.needs_reconciliation || item.anomaly || item.acceptance_contested) && <p className="onesesh-caution">{item.acceptance_contested ? "Acceptance is contested. " : ""}{item.needs_reconciliation ? "Current reconciliation is required. " : ""}{item.anomaly ? "An anomaly is recorded." : ""}</p>}
          <details><summary>Result identity and integrity</summary><p>Outcome {item.outcome_id}</p><p>Execution {item.execution_id}</p>
            <ul>{item.artifacts.map((artifact) => <li key={artifact.sha256}>{artifact.sha256}: {artifact.integrity.replaceAll("_", " ")} ({artifact.size_bytes} bytes)</li>)}</ul>
            <p>{item.restricted_or_missing_artifact_count} restricted or missing artifacts omitted. No private bytes are requested.</p></details>
          <button type="button" disabled={pending || item.seen || !supported.includes("human_result_seen")}
            onClick={() => review("human_result_seen", {outcome_id: item.outcome_id})}>Review mark as seen</button>
        </li>)}</ol>}
      {!supported.includes("human_result_seen") && <p className="onesesh-note">This service does not advertise result acknowledgements.</p>}
      {error?.type === "human_result_seen" && <p className="onesesh-caution" role="alert">{error.message}</p>}
    </section>
    <p className="onesesh-note">Review appears in the command panel above. Recorded state changes only after a verified receipt and a refreshed snapshot.</p>
  </section>;
}
