import {useState} from "react";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
import {downloadEpisodeEvidence} from "./episodeEvidence.ts";
import type {PreparationRunner} from "./RustConversationPreparation.tsx";
import type {CheckpointEvidence} from "./olmoCheckpointEvidence.ts";
import type {TrainingLoss} from "./olmoTrainingLoss.ts";

function LossMeasurements({loss}: {loss: TrainingLoss | null}) {
  return <details><summary>Writer training loss</summary>
    {loss ? <>
      <p>Each mean covers the same {loss.targetTokens} target tokens from two episodes, measured before the next optimizer step.</p>
      <table aria-label="Writer training loss by completed updates"><thead><tr>
        <th scope="col">Completed updates</th><th scope="col">Mean training loss per target token</th>
      </tr></thead><tbody>{loss.means.map((mean, step) => <tr key={step}><th scope="row">{step}</th><td>{mean}</td></tr>)}</tbody></table>
      <p>The last measurement occurred after update 2. The writer supplied no loss measurement after update 3.</p>
      <dl><dt>Training episodes, in order</dt><dd>{loss.episodeIds.map(id => <div key={id}><code>{id}</code></div>)}</dd>
        <dt>Writer report SHA-256</dt><dd><code>{loss.writerHash}</code></dd></dl>
    </> : <p>A complete, comparable three-step loss series is unavailable in this writer report.</p>}
  </details>;
}

export function OlmoCheckpointPanel({episode, busy, run}: {episode: EpisodeSnapshot; busy: boolean; run: PreparationRunner}) {
  const [result, setResult] = useState<{evidence: CheckpointEvidence; digest: string} | null | undefined>(undefined);
  function read(download = false) {
    setResult(undefined);
    void run((client, signal) => client.readCheckpointEvidence(episode, signal), value => {
      if (download && value) downloadEpisodeEvidence(value.bytes, value.digest);
      setResult(value && {evidence: value.evidence, digest: value.digest});
    });
  }
  return <section aria-label="OLMo checkpoint evidence">
    <h4>OLMo checkpoint evidence</h4>
    <button type="button" disabled={busy} onClick={() => read()}>Read checkpoint evidence</button>
    {result === null && <p>No checkpoint evidence is available to this investigation.</p>}
    {result && <>
      <p>The independent readers restored both published checkpoints. Language quality and generalization were not measured.</p>
      <ul>{result.evidence.checkpoints.map(row => <li key={row.step}><strong>Update {row.step}</strong>
        <details><summary>Reader receipt and model reference</summary><dl>
          <dt>Restored checkpoint</dt><dd><code>{row.reference}</code></dd>
          <dt>Reader report SHA-256</dt><dd><code>{row.result}</code></dd>
          <dt>Readback command</dt><dd><code>{row.receipt}</code></dd>
          <dt>Readback ledger head</dt><dd><code>{row.receiptHead}</code></dd>
        </dl></details></li>)}</ul>
      <LossMeasurements loss={result.evidence.trainingLoss}/>
      <p>At source ledger event {result.evidence.sequence}, {result.evidence.unsettled.length
        ? "charges remained unsettled for " + result.evidence.unsettled.join(", ") + "."
        : "charges were settled for all four recorded roles."} Accounting covers the parent, writer and two readers.</p>
      <details><summary>Source ledger and evidence</summary><dl>
        <dt>Generation</dt><dd>{result.evidence.generation}</dd><dt>Source head</dt><dd><code>{result.evidence.head}</code></dd>
        <dt>Campaign SHA-256</dt><dd><code>{result.evidence.campaign}</code></dd>
        <dt>Export SHA-256</dt><dd><code>{result.digest}</code></dd>
      </dl></details>
      <button type="button" disabled={busy} onClick={() => read(true)}>Download checkpoint evidence</button>
    </>}
  </section>;
}
