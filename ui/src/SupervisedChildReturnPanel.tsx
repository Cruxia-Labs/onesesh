import {useState} from "react";
import type {ChildReturnView} from "./childReturnEvidence.ts";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
import type {PreparationRunner} from "./RustConversationPreparation.tsx";

export function SupervisedChildReturnPanel({episode, busy, run}: {episode: EpisodeSnapshot; busy: boolean; run: PreparationRunner}) {
  const [current, setCurrent] = useState<ChildReturnView | null>();
  function read() {
    setCurrent(undefined);
    void run((client, signal) => client.readSupervisedChildReturn(episode, signal), setCurrent);
  }
  return <details>
    <summary>Supervised child check</summary>
    <button type="button" disabled={busy} onClick={read}>Read check and reply</button>
    {current === null && <p>No supervised child reply is available in this investigation.</p>}
    {current && <>
      <h4>Check result</h4>
      <p>{current.instrument} · {current.caseName} case</p>
      <p>Authorized by {current.authorizedBy}. Executed by {current.executedBy}.</p>
      <pre className="rc-message-body">{current.result}</pre>
      <h4>Child’s response</h4>
      {current.answer ? <pre className="rc-message-body">{current.answer}</pre> : <p>The model returned an empty response.</p>}
      <details><summary>Model and original receipts</summary><dl>
        <dt>Model</dt><dd><code>{current.model}</code></dd>
        <dt>Check result SHA-256</dt><dd><code>{current.checkDigest}</code></dd>
        <dt>Numerical reply SHA-256</dt><dd><code>{current.responseDigest}</code></dd>
        <dt>Return receipt head</dt><dd><code>{current.receiptHead}</code></dd>
      </dl></details>
    </>}
  </details>;
}
