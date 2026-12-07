import { useRef, useState } from "react";
import { ScientificRevisionClient2093, revisionArgs, revisionSupport, type PendingRevision, type RevisionSupport } from "./scientificRevision2093.ts";

const example = JSON.stringify({session_id: "investigator-id", expected_version: 1,
  interpretation_record_id: "owned-interpretation-id", revises: "prior-record-id", dependencies: [],
  grant_ids: ["existing-result-grant-id"], require_complete_outputs: true}, null, 2);

/** Explicit director action; the ordinary App remains mounted unchanged. */
export function ScientificRevisionPanel2093() {
  const bearer = useRef<HTMLInputElement>(null), director = useRef<HTMLInputElement>(null);
  const [support, setSupport] = useState<RevisionSupport>();
  const [draft, setDraft] = useState(example), [review, setReview] = useState<PendingRevision>();
  const [message, setMessage] = useState("Read the current mounted capability before reviewing a publication.");
  const [busy, setBusy] = useState(false), [blocked, setBlocked] = useState(false);
  const inFlight = useRef(false);
  const retainedClient = useRef<ScientificRevisionClient2093>();
  function client(s = support) {
    if (!s || !navigator.locks) throw new Error("A verified mounted capability and Web Locks are required.");
    const old = retainedClient.current;
    if (old && old.support.coordinator_id !== s.coordinator_id && old.pending() !== null)
      throw new Error("Reconnect to the original coordinator to reconcile its saved revision.");
    if (!old || old.support.coordinator_id !== s.coordinator_id)
      retainedClient.current = new ScientificRevisionClient2093(window.localStorage, s, (name, action) => navigator.locks.request(name, action));
    else old.select(s);
    return retainedClient.current!;
  }
  async function action(work: () => Promise<void>) {
    if (inFlight.current) return;
    inFlight.current = true; setBusy(true);
    try { await work(); }
    catch { setMessage("The action was refused or its outcome is uncertain. Keep any saved identity and check only its receipt; do not resend."); }
    finally { inFlight.current = false; setBusy(false); }
  }
  async function refresh() {
    await action(async () => {
      if (!bearer.current?.value.trim()) throw new Error("Service credential required");
      const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 30000);
      try {
        const response = await fetch("/api/snapshot", {headers: {Authorization: "Bearer " + bearer.current.value},
          cache: "no-store", credentials: "omit", redirect: "error", signal: controller.signal});
        if (!response.ok) throw new Error("Read refused");
        const s = revisionSupport(await response.json());
        setSupport(s); setReview(undefined);
        try { const pending = client(s).pending(); setBlocked(pending !== null);
          setMessage(pending ? "Saved revision restored. Re-enter credentials and check its receipt only." :
            "Mounted API verified. Scientific eligibility is revalidated only inside publication, not established by this read."); }
        catch { setBlocked(true); setMessage("Another saved command occupies the shared owner inbox. Reconcile it in the original App; nothing was sent."); }
      } finally { clearTimeout(timer); }
    });
  }
  function prepare() {
    try {
      if (busy || blocked || client().pending()) throw new Error("Resolve pending command");
      setReview(client().prepare(revisionArgs(JSON.parse(draft))));
      setMessage("Review the exact existing interpretation, prior record, grants and exposure requirement. This publishes no replacement text and launches no work.");
    } catch { setMessage("Review refused. Refresh exact current references and resolve any saved command first."); }
  }
  async function send() {
    if (!review || !support) return;
    await action(async () => {
      const selected = review;
      // Once invoked, this review cannot become another send after any failure.
      setReview(undefined); setBlocked(true);
      const receipt = await client().send(selected, support.head, bearer.current?.value ?? "", director.current?.value ?? "");
      setBlocked(receipt.status !== "committed");
      setMessage(receipt.status === "committed" ? `Original revision committed at ${String(receipt.committed_head)}. Current observed head: ${String(receipt.observed_head)}. Refresh the original App to inspect it.` :
        "Receipt not observed. This does not authorize resend; retain the command for operator reconciliation.");
    });
  }
  async function reconcile() {
    await action(async () => {
      const receipt = await client().reconcile(bearer.current?.value ?? "", director.current?.value ?? "");
      setBlocked(receipt.status !== "committed");
      setMessage(receipt.status === "committed" ? `Original commit ${String(receipt.committed_head)}; observed head ${String(receipt.observed_head)}. Receipt is historical; current scientific usability is unknown.` :
        "No original receipt was observed. Saved identity remains unresolved; no resend is authorized.");
    });
  }
  return <section className="revision2093" aria-labelledby="scientific-revision-title">
    <h2 id="scientific-revision-title">Publish a source-linked scientific revision</h2>
    <p>Director-only, provisional interpretation. No new model response, scientific confirmation, compute or spend is asserted.</p>
    <div className="revision2093-credentials">
    <label>Service credential (memory only)<input ref={bearer} type="password" autoComplete="off" /></label>
    <label>Separate director credential (memory only)<input ref={director} type="password" autoComplete="off" /></label>
    </div>
    <button disabled={busy} onClick={() => void refresh()}>Read mounted revision capability</button>
    <label>Exact revision arguments<textarea value={draft} disabled={busy || blocked || !!review} onChange={e => setDraft(e.target.value)} rows={12} /></label>
    <button disabled={busy || blocked || !support || !!review} onClick={prepare}>Review revision</button>
    {review && <><pre tabIndex={0} aria-label="Credential-free revision command for review">{JSON.stringify(review.command, null, 2)}</pre><button disabled={busy} onClick={() => void send()}>Publish this revision once</button>
      <button disabled={busy} onClick={() => setReview(undefined)}>Discard unsent review</button></>}
    <button disabled={busy || !support} onClick={() => void reconcile()}>Check saved revision receipt (never resend)</button>
    <p role="status">{message}</p>
  </section>;
}
