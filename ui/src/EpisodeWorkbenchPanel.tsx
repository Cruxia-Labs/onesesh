import {useState} from "react";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
import {ConversationJournal, conversationBytes, validConversationContent, type ConversationInfo,
  type ConversationInvestigation, type ConversationSession} from "./rustConversation.ts";
import type {ConversationResolution} from "./rustConversationApi.ts";
import type {PreparationRunner} from "./RustConversationPreparation.tsx";
import {EpisodeProgressPanel, SelectedExecutionPanel} from "./EpisodeProgressPanel.tsx";
import {EpisodeRecordPanel} from "./EpisodeRecordPanel.tsx";
import {SupervisedChildReturnPanel} from "./SupervisedChildReturnPanel.tsx";
import {CatechismActionsPanel} from "./CatechismActionsPanel.tsx";
import {CruxCapsuleScrubberPanel} from "./CruxCapsuleScrubberPanel.tsx";
import {OlmoCheckpointPanel} from "./OlmoCheckpointPanel.tsx";
import {CodexCapturePanel} from "./CodexCapturePanel.tsx";

const actionLabels = {not_recorded: "No next action recorded", source_unavailable: "Action source unavailable",
  pending: "Follow-up question pending", completed: "Follow-up question recorded", requires_reauthoring: "Action needs reauthoring"};

/** All facts come from one scoped return read. A recorded action is not dispatch permission. */
export function EpisodeWorkbenchPanel({info, session, investigation, busy, blocked, run, onResolution, invalidation, opened}: {
  info: ConversationInfo; session: ConversationSession; investigation: ConversationInvestigation; busy: boolean; blocked: boolean;
  run: PreparationRunner; onResolution: (result: ConversationResolution) => void;
  invalidation: number; opened: {value: EpisodeSnapshot; invalidation: number} | null;
}) {
  const [snapshot, setSnapshot] = useState(opened), [question, setQuestion] = useState("");
  const episode = snapshot?.invalidation === invalidation ? snapshot.value : null;
  function setEpisode(value: EpisodeSnapshot | null) {setSnapshot(value && {value, invalidation});}
  function refresh() {
    // Clear previously disclosed action/evidence before rechecking current source access, including failed refreshes.
    setEpisode(null);
    void run((client, signal) => client.readEpisode(info, session, investigation.id, signal, opened?.value.selectedExecution?.id), setEpisode);
  }
  function record() {
    if (!episode || episode.action.status !== "pending" || blocked || busy || !validConversationContent(question)) return;
    const current = episode, retainedQuestion = question;
    setEpisode(null);
    void run((client, signal) => client.recordEpisodeFollowup(new ConversationJournal(window.localStorage), info, current, retainedQuestion, signal), result => {
      onResolution(result);
      if (result.kind === "committed") setQuestion(value => value === retainedQuestion ? "" : value);
    });
  }
  return <section className="rc-open-investigation" aria-label="Episode workbench">
    <h3>Episode workbench</h3>
    <button type="button" disabled={busy} onClick={refresh}>{episode ? "Refresh episode" : "Read current episode"}</button>
    {!episode ? <p className="rc-muted">Episode state has not been read, or needs a fresh read. Current action and evidence are unknown.</p> : <>
      <h4>{actionLabels[episode.action.status]}</h4>
      <p className="rc-message-body">Current question: {episode.investigation.question}</p>
      <p>Investigation mode: {episode.investigation.mode}. Version {episode.investigation.version}.</p>
      {episode.selectedExecution && <SelectedExecutionPanel selected={episode.selectedExecution}/>}
      <EpisodeProgressPanel state={episode.progress} busy={busy} run={run} onInvalidate={() => setEpisode(null)}/>
      {episode.action.status === "not_recorded" && <p>No authored next action is recorded. This does not establish that the episode is complete.</p>}
      {episode.action.status === "source_unavailable" && <p>The current source cannot be disclosed. The action and cited evidence are unavailable; a follow-up cannot be recorded from this view.</p>}
      {"record" in episode.action && <>
        <p className="rc-message-body">{episode.action.record.instruction}</p>
        {episode.action.status === "requires_reauthoring" && <p>The investigation changed after this action was authored. It needs an explicit new action before a follow-up can be recorded.</p>}
        {episode.action.status === "completed" && <p>Follow-up {episode.action.record.completedFollowupId} was recorded. This completes only this authored action; scientific completion is not established.</p>}
        <details><summary>Action references</summary><dl>
          <dt>Author command</dt><dd>{episode.action.record.authorCommandId}</dd>
          <dt>Action version</dt><dd>{episode.actionVersion}</dd>
          <dt>Investigation version when authored</dt><dd>{episode.action.record.investigationVersion}</dd>
        </dl></details>
        {!episode.source && <p>The original investigation question is this action’s source. No scientific record is cited.</p>}
      </>}
      {/^cx-investigation-[a-f0-9]{64}$/.test(episode.investigation.id) && <OlmoCheckpointPanel key={episode.head} episode={episode} busy={busy} run={run}/>}
      <SupervisedChildReturnPanel key={episode.head + ":" + episode.investigation.id} episode={episode} busy={busy} run={run}/>
      <CatechismActionsPanel info={info} session={session} investigation={episode.investigation} busy={busy}/>
      <CruxCapsuleScrubberPanel/>
      <EpisodeRecordPanel episode={episode} busy={busy} run={run}/>
      <h4>Investigator forecast</h4>
      {episode.forecast.status === "recorded" ? <>
        <p>{episode.forecast.origin === "fixture" ? "Scripted rehearsal" : "Live provider forecast"} · {episode.forecast.model} ({episode.forecast.investigator})</p>
        <p>Predicted post-edit error: {episode.forecast.direction}. A forecast is not an observed result or scientific revision.</p>
        <p>{episode.forecast.draw ? `${episode.forecast.draw.size} worlds; seed ${episode.forecast.draw.seed}.` : "No development sample assigned."}</p>
        <details><summary>Forecast references</summary><dl><dt>Route</dt><dd>{episode.forecast.route}</dd>
          <dt>Prediction command</dt><dd>{episode.forecast.prediction}</dd><dt>Plan SHA-256</dt><dd>{episode.forecast.plan}</dd>
          {episode.forecast.draw && <><dt>Sample SHA-256</dt><dd>{episode.forecast.draw.digest}</dd></>}
        </dl></details>
      </> : <p>{episode.forecast.status === "not_recorded" ? "No forecast recorded." :
        episode.forecast.status === "source_unavailable" ? "Forecast source unavailable under current access." : "Forecast records not supplied."}</p>}
      {episode.action.status === "pending" && <form className="rc-stack" onSubmit={event => {event.preventDefault(); record();}}>
        <label htmlFor="rc-followup">Follow-up question</label>
        <textarea id="rc-followup" rows={4} value={question} disabled={busy || blocked} onChange={event => setQuestion(event.target.value)}/>
        <p className="rc-muted">{conversationBytes(question).toLocaleString()} / 65,536 UTF-8 bytes. Recording retains this question and completes the authored action. It does not send a model request or dispatch work.</p>
        <button type="submit" disabled={busy || blocked || !validConversationContent(question)}>Record follow-up question</button>
      </form>}
      <details><summary>Snapshot references</summary>
        <p className="rc-muted">Lab head <code>{episode.head}</code>. Session version {episode.sessionVersion}. Read again after any change. Mode, forecast and action status grant no execution or retry permission.</p>
      </details>
    </>}
    <CodexCapturePanel key={JSON.stringify([info.generation, session.id, investigation.id, invalidation])}
      info={info} session={session.id} investigation={investigation.id} busy={busy} run={run}/>
  </section>;
}
