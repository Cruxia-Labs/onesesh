import {useState} from "react";
import {downloadEpisodeEvidence} from "./episodeEvidence.ts";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
import type {EpisodeOpenReview, EpisodeRecordDetail, EpisodeRecordPage, EpisodeEvidenceBinding} from "./episodeRecords.ts";
import type {PreparationRunner} from "./RustConversationPreparation.tsx";
import {adapterCaseRows, adapterSourceLabels, trainingRespondsTo, type AdapterCaseRows} from "./adapterDecisionEvidence.ts";
import {evidenceTables, type EvidenceTable} from "./evidenceTables.ts";
import {VerifiedEvidenceTables} from "./VerifiedEvidenceTables.tsx";

/** Decode only the bounded preview. The verified original may be arbitrary bytes. */
function preview(bytes: Uint8Array): string | null {
  const limit = 8192;
  try {
    const text = new TextDecoder("utf-8", {fatal: true}).decode(bytes.subarray(0, limit), {stream: bytes.length > limit});
    return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text) ? null : text;
  } catch { return null; }
}

export function EpisodeRecordPanel({episode, run, busy}: {episode: EpisodeSnapshot; run: PreparationRunner; busy: boolean}) {
  const source = episode.source;
  const [page, setPage] = useState<EpisodeRecordPage | null>(null);
  const [record, setRecord] = useState<EpisodeRecordDetail | null>(null);
  const [evidence, setEvidence] = useState<{binding: EpisodeEvidenceBinding; length: number; text: string | null; comparison: AdapterCaseRows | null; respondsTo: EpisodeEvidenceBinding | null; tables: EvidenceTable[]} | null>(null);
  const [review, setReview] = useState<{detail: EpisodeOpenReview; length: number; text: string | null} | null>(null);

  function readPage(offset: number) {
    setPage(null); setRecord(null); setEvidence(null); setReview(null);
    void run((client, signal) => client.readScientificRecords(episode, offset, signal), setPage);
  }
  function readRecord(id: string) {
    setRecord(null); setEvidence(null); setReview(null);
    void run((client, signal) => client.readScientificRecord(episode, id, signal), setRecord);
  }
  function readEvidence(binding: EpisodeEvidenceBinding, download = false) {
    if (!record) return;
    setEvidence(null); setReview(null);
    void run((client, signal) => client.readCitedEvidence(episode, record.id, binding, signal), bytes => {
      if (download) downloadEpisodeEvidence(bytes, binding.digest);
      const comparison = record.adapterSources?.readback.grantId === binding.grantId ? adapterCaseRows(bytes, record.adapterSources) : null;
      const respondsTo = record.adapterSources?.selection.grantId === binding.grantId ? trainingRespondsTo(bytes,
        {generation: episode.generation, session: episode.session, investigation: episode.investigation.id}, record.citedEvidence) : null;
      setEvidence({binding, length: bytes.length, text: preview(bytes), comparison, respondsTo, tables: comparison ? [] : evidenceTables(bytes)});
    });
  }
  function readReview(reviewId: string, download = false) {
    if (!record || !record.openReviewIds.includes(reviewId)) return;
    setEvidence(null); setReview(null);
    void run((client, signal) => client.readOpenReview(episode, record.id, reviewId, signal), ({detail, bytes}) => {
      if (download && bytes && detail.source) downloadEpisodeEvidence(bytes, detail.source.digest);
      setReview({detail, length: bytes?.length ?? 0, text: bytes ? preview(bytes) : null});
    });
  }
  return <section className="rc-record-history" aria-label="Scientific records">
    <h4>Scientific records</h4>
    {source && <section aria-label="Cited scientific record">
      <h5>Cited scientific record</h5>
      <button type="button" disabled={busy} aria-pressed={source.id === record?.id}
        onClick={() => readRecord(source.id)}>Read cited record · {source.id}</button>
      <p className="rc-message-body">{source.kind} · {source.statement}</p>
      <p>{source.openReviewIds.length} open review references on this record. This count is not the episode’s obligation count.</p>
      <details><summary>Source document and references</summary><p>SHA-256 <code>{source.digest}</code></p>
        {!!source.openReviewIds.length && <p>Reviews: {source.openReviewIds.join(", ")}</p>}
        <pre tabIndex={0}>{source.documentJson}</pre>
      </details>
      <p className="rc-muted">Document bytes match the retained digest. A publication and its statement do not independently establish scientific validity.</p>
    </section>}
    <button type="button" disabled={busy} onClick={() => readPage(0)}>{page ? "Refresh scientific records" : "Read scientific records"}</button>
    {page && <>
      {page.totalSlots === 0 ? <p>This investigation has no scientific records.</p> : <>
        <ul className="rc-record-list">{page.items.map((item, index) => <li key={item.accessible ? item.id : index}>
          {item.accessible ? <button type="button" disabled={busy} aria-pressed={item.id === record?.id}
            onClick={() => readRecord(item.id)}>{item.kind} · {item.id}</button> : "Record unavailable under current access"}
        </li>)}</ul>
        {(page.offset > 0 || page.nextOffset !== null) && <div className="rc-controls">
          <span>Records {page.offset + 1}–{page.offset + page.items.length} of {page.totalSlots}</span>
          {page.offset > 0 && <button type="button" disabled={busy} onClick={() => readPage(Math.max(0, page.offset - page.limit))}>Previous records</button>}
          {page.nextOffset !== null && <button type="button" disabled={busy} onClick={() => readPage(page.nextOffset!)}>Next records</button>}
        </div>}
      </>}
    </>}
    {record && <article aria-label="Selected scientific record">
      <h5>{record.kind} · {record.id}</h5>
      <p className="rc-message-body">{record.statement}</p>
      {record.revises && <p>Revises <button type="button" disabled={busy}
        onClick={() => readRecord(record.revises!)}>{record.revises}</button></p>}
      {!!record.dependencies.length && <details><summary>Record dependencies ({record.dependencies.length})</summary>
        <ul className="rc-record-list">{record.dependencies.map(dependency => <li key={dependency.record_id}>
          <button type="button" disabled={busy} onClick={() => readRecord(dependency.record_id)}>{dependency.record_id}</button>
          <small>{dependency.kind.replaceAll("_", " ")} dependency · version {dependency.version}</small>
        </li>)}</ul>
      </details>}
      {!!record.openReviewIds.length && <><h5>Open reviews</h5>
        <ul className="rc-record-list">{record.openReviewIds.map(id => <li key={id}>
          <button type="button" disabled={busy} aria-pressed={review?.detail.id === id}
            onClick={() => readReview(id)}>Read review · {id}</button>
        </li>)}</ul></>}
      {review && <section aria-label="Selected review">
        <h5>Reason for reassessment</h5>
        {review.detail.source ? <>
          {review.text === null ? <p>Binary reason document</p> : <>
            {review.length > 8192 && <p>Text preview of the first 8,192 bytes</p>}
            <pre tabIndex={0}>{review.text}</pre></>}
          <p>Verified {review.length.toLocaleString()} bytes · SHA-256 <code>{review.detail.source.digest}</code></p>
          <button type="button" disabled={busy} onClick={() => readReview(review.detail.id, true)}>Download review reason</button>
        </> : review.detail.triggerRecord && <p>Triggering publication{" "}
          <button type="button" disabled={busy} onClick={() => readRecord(review.detail.triggerRecord!)}>{review.detail.triggerRecord}</button>
        </p>}
        <ul className="rc-record-list">{review.detail.reasons.map((reason, index) => <li key={index}>
          Changed record <button type="button" disabled={busy} onClick={() => readRecord(reason.changed)}>{reason.changed}</button>
          {reason.via !== reason.changed && <> via <button type="button" disabled={busy}
            onClick={() => readRecord(reason.via)}>{reason.via}</button></>}
          <small>{reason.dependencyKind.replaceAll("_", " ")} dependency</small>
        </li>)}</ul>
        <small>Assessment {review.detail.assessment}</small>
      </section>}
      <details><summary>Original record document</summary>
        <p>SHA-256 <code>{record.digest}</code></p><pre tabIndex={0}>{record.documentJson}</pre></details>
      {record.citedEvidence.length > 0 && <><h5>Cited evidence</h5>
        <ul className="rc-record-list">{record.citedEvidence.map(binding => {
          const role = (Object.keys(adapterSourceLabels) as (keyof typeof adapterSourceLabels)[])
            .find(key => record.adapterSources?.[key].grantId === binding.grantId);
          return <li key={binding.grantId}>
            <button type="button" disabled={busy} onClick={() => readEvidence(binding)}>{role ? adapterSourceLabels[role] : "Read evidence · " + binding.grantId}</button>
            <small>{role && binding.grantId + " · "}Grant version {binding.version}</small>
          </li>;
        })}</ul></>}
      {evidence && <div aria-label="Verified evidence">
        {evidence.respondsTo && <button type="button" disabled={busy} onClick={() => readEvidence(evidence.respondsTo!)}>
          Read decision this training responds to
        </button>}
        {evidence.comparison && <section aria-label="Development comparison">
          <h5>Development comparison</h5>
          <p>The independent reader reported that the child {evidence.comparison.passed ? "passed" : "did not pass"} the development check.</p>
          <table className="rc-adapter-comparison"><caption>Recorded model outputs</caption><thead><tr><th scope="col">Case</th><th scope="col">Parent</th>
            <th scope="col">Child</th><th scope="col">Adapter disabled</th></tr></thead>
            <tbody>{evidence.comparison.cases.map(row => <tr key={row.id}>
              <th scope="row">{row.id}<small> · {row.role}</small></th>
              <td><code>{row.parent}</code><small> · {row.parentCorrect ? "matched" : "missed"} target</small></td>
              <td><code>{row.child}</code><small> · {row.childCorrect ? "matched" : "missed"} target</small></td>
              <td><code>{row.disabled}</code></td>
            </tr>)}</tbody></table>
        </section>}
        <p>Verified {evidence.length.toLocaleString()} bytes · SHA-256 <code>{evidence.binding.digest}</code></p>
        <VerifiedEvidenceTables key={evidence.binding.digest} tables={evidence.tables}/>
        {evidence.text === null ? <p>Binary evidence</p> :
          <><p>{evidence.length > 8192 ? "Text preview of the first 8,192 bytes" : "Complete text"}</p>
            <pre tabIndex={0}>{evidence.text}</pre></>}
        <button type="button" disabled={busy} onClick={() => readEvidence(evidence.binding, true)}>Download verified original</button>
      </div>}
    </article>}
  </section>;
}
