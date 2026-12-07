import {useState} from "react";
import {appendEpisodeProgress, exactNanoUsd, type EpisodeProgress, type ProgressExecution, type ProgressState, type SelectedExecution} from "./episodeProgress.ts";
import type {PreparationRunner} from "./RustConversationPreparation.tsx";

const readable = (value: string) => value.replaceAll("_", " ");

function ExecutionItem({execution, expanded = false}: {execution: ProgressExecution; expanded?: boolean}) {
  return <li>
    <h5>{execution.id} · {readable(execution.status)}</h5>
    <p>{execution.resource} · version {execution.version}. {execution.hasOpenObligation ? "Open work or accounting obligation recorded." : "No open work or accounting obligation recorded for this execution."}</p>
    {execution.pendingTraining && <p>Tiny training is waiting for CPU admission. This investigator has used {execution.pendingTraining.consumedResponses} of {execution.pendingTraining.allowance} replies.
      {" "}To pursue the request, extend its response allowance so it can receive the training result.</p>}
    {(execution.needsReconciliation || execution.hardConflict) && <p className="rc-error">
      {execution.needsReconciliation ? "Reconciliation required. " : ""}{execution.hardConflict ? "A hard conflict is recorded. " : ""}No retry is authorized by this read.</p>}
    <dl className="rc-progress-accounting"><dt>Original reservation</dt><dd>{exactNanoUsd(execution.reservation)}</dd>
      <dt>Still held</dt><dd>{exactNanoUsd(execution.effectiveHold)}</dd><dt>Settled spend</dt><dd>{exactNanoUsd(execution.settledSpend)}</dd></dl>
    <p className="rc-muted">Recipient: {readable(execution.recipient.kind)}{execution.recipient.investigatorId ? ` · ${execution.recipient.investigatorId}` : ""}. Human delivery is not projected.</p>
    <details open={expanded || undefined}><summary>Attempts and collection references ({execution.attempts.length})</summary>
      {!execution.attempts.length ? <p>No attempts are recorded on this execution.</p> : <ul>{execution.attempts.map(attempt => <li key={attempt.id}>
        <p>{attempt.id} · {readable(attempt.status)}. Settlement {attempt.settled ? "recorded" : "not recorded"}.
          {attempt.knownCost === null ? " Cost unknown." : ` Known cost ${exactNanoUsd(attempt.knownCost)}.`}</p>
        {attempt.collection ? <p>Retained collection: {attempt.collection.entityKey}; {attempt.collection.origin}; outcome {attempt.collection.outcome}.
          The retained execution/attempt binding was checked. Artifact bytes and scientific validity were not reverified.</p> :
          attempt.unsentClosure ? <p>Cancelled before send · {attempt.unsentClosure}.</p> :
          <p className="rc-muted">No collection reference is projected for this attempt.</p>}
      </li>)}</ul>}
    </details>
  </li>;
}

export function SelectedExecutionPanel({selected}: {selected: SelectedExecution}) {
  return <section className="rc-episode-progress" aria-label="Selected execution">
    <h4>Selected execution</h4>
    {selected.status === "available" ? <ul className="rc-progress-items"><ExecutionItem execution={selected.value} expanded/></ul> :
      <p>{selected.id} · {selected.reason === "missing"
        ? "This lab could not find the execution in this episode or does not support the exact execution read."
        : "The execution could not be verified against this episode snapshot. Refresh the episode to try again."}</p>}
  </section>;
}

/** Pure display shared by the live component and static rendering checks. */
export function EpisodeProgressView({page, executions, busy = false, onMore}: {
  page: EpisodeProgress; executions: ProgressExecution[]; busy?: boolean; onMore?: () => void;
}) {
  return <section className="rc-episode-progress" aria-label="Current episode work">
    <h4>Current work</h4>
    <p>Lab pause flag: {page.labPaused ? "paused" : "open"}.</p>
    <p>{executions.length} current scientific {executions.length === 1 ? "execution" : "executions"} shown.
      {page.hasMore ? " More scoped executions are available." : " All scoped current scientific executions have been read."}</p>
    {!executions.length && <p>No current scientific executions were found in this scoped read. This is not a zero-obligation or completion claim.</p>}
    <ul className="rc-progress-items">{executions.map(execution => <ExecutionItem key={execution.id} execution={execution}/>)}</ul>
    {page.hasMore && <button type="button" onClick={onMore} disabled={busy || !onMore}>Read more execution states</button>}
    <h4>Associated queue</h4>
    <p>{page.queue.items.length} items shown.{page.queue.coverage === "partial" ? " This queue view is partial; additional items are unknown." : " All scoped current queue items are shown."}</p>
    {!!page.queue.items.length && <ul>{page.queue.items.map(item => <li key={item.id}>{item.id} · {readable(item.status)}</li>)}</ul>}
    <p className="rc-muted">Other obligations, human delivery and scientific completion are not covered.</p>
    <details><summary>Scope and verification</summary>
      <p>Unassociated, imported and administrative obligations are not projected. Scientific reviews and episode completion remain unknown.</p>
      <p>Queue states describe custody. Returned does not mean scientific completion. The lab pause flag does not establish dispatch permission.</p>
      <p>These are retained accounting facts, not a live provider bill. Collection references check retained ownership; artifact bytes and output delivery are not reverified.</p>
      <p>Earlier collection observations are not enumerated.</p>
    </details>
  </section>;
}

function PagedEpisodeProgress({initial, busy, run, onInvalidate}: {initial: EpisodeProgress; busy: boolean; run: PreparationRunner; onInvalidate: () => void}) {
  const [state, setState] = useState({page: initial, executions: initial.executions});
  function more() {
    if (busy || !state.page.hasMore) return;
    void run(async (client, signal) => {
      try {
        const next = await client.readProgressPage(state.page, signal);
        return {page: next, executions: appendEpisodeProgress(state.page, next, state.executions)};
      } catch (error) {onInvalidate(); throw error;}
    }, next => {
      setState(next);
    });
  }
  return <EpisodeProgressView page={state.page} executions={state.executions} busy={busy} onMore={more}/>;
}

export function EpisodeProgressPanel({state, busy, run, onInvalidate}: {state: ProgressState; busy: boolean; run: PreparationRunner; onInvalidate: () => void}) {
  if (state.status === "unavailable") return <section aria-label="Current episode work">
    <h4>Current work</h4>
    <p>{state.reason === "not_supplied" ? "This lab has not supplied scoped work progress." : "Work progress could not be matched to this episode snapshot."}
      {" "}Execution stages, outstanding work and holds are unknown.</p>
    <p className="rc-muted">Result delivery, scientific reviews and episode completion are not established by this read.</p>
  </section>;
  return <PagedEpisodeProgress key={`${state.value.generation}:${state.value.head}:${state.value.investigation}`}
    initial={state.value} busy={busy} run={run} onInvalidate={onInvalidate}/>;
}
