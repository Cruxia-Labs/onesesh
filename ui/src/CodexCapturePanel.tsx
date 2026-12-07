import {useRef, useState} from "react";
import {omissionLabels, type CaptureCoverage, type CapturedPageView, type selectedMessage} from "./codexCapture.ts";
import type {ConversationInfo} from "./rustConversation.ts";
import {ConversationHttpError} from "./rustConversationApi.ts";
import type {PreparationRunner} from "./RustConversationPreparation.tsx";

type View = CaptureCoverage | {kind: "error"; message: string};
type MessageView = {kind: "read"; message: ReturnType<typeof selectedMessage>} | {kind: "unavailable"};
export function CodexCapturePanel({info, session, investigation, run, busy}: {
  info: ConversationInfo; session: string; investigation: string; run: PreparationRunner; busy: boolean;
}) {
  const [view, setView] = useState<View | null>(null);
  const [message, setMessage] = useState<MessageView | null>(null);
  const messageRequest = useRef(0);
  function clearMessage() { messageRequest.current++; setMessage(null); }
  function openMessage(page: CapturedPageView, id: string) {
    if (busy) return;
    clearMessage();
    const request = messageRequest.current;
    void run(async (client, signal): Promise<MessageView> => {
      try { return {kind: "read", message: await client.readCapturedMessage(page, id, signal)}; }
      catch { signal.throwIfAborted(); return {kind: "unavailable"}; }
    }, result => { if (messageRequest.current === request) setMessage(result); });
  }
  function read(earlierThan?: Extract<CaptureCoverage, {kind: "available"}>) {
    if (busy) return;
    clearMessage();
    setView(null);
    void run(async (client, signal): Promise<View> => {
      try { return await client.readCodexCapture(info, session, investigation, signal, earlierThan); }
      catch (error) {
        signal.throwIfAborted();
        const denied = error instanceof ConversationHttpError && (error.status === 401 || error.status === 403);
        return {kind: "error", message: denied ? "Access denied. Reconnect with the lab’s owner token."
          : "Couldn’t verify this capture page. Read the latest page again or reconnect to the lab."};
      }
    }, setView);
  }
  return <details className="rc-capture" onToggle={e => { if (!e.currentTarget.open) clearMessage(); }}><summary>Codex source coverage</summary>
    <button type="button" disabled={busy} onClick={() => read()}>{view ? "Refresh latest page" : "Read latest page"}</button>
    {view?.kind === "missing" && <p role="status">No capture stream is visible for this investigation. Earlier releases also return an empty lookup.</p>}
    {view?.kind === "unavailable" && <p role="status">This lab cannot provide capture coverage for this investigation.</p>}
    {view?.kind === "error" && <p role="status">{view.message}</p>}
    {view?.kind === "available" && <>
      <dl><dt>Last captured cursor</dt><dd><code>{view.stream.cursor}</code></dd>
        <dt>Page</dt><dd>{view.page.version} of {view.stream.version} · {view.page.phase === "backfill" ? "Backfill" : "Live capture"}
          {view.page.cursor !== view.stream.cursor && <> · <code>{view.page.cursor}</code></>}</dd></dl>
      <p>{view.page.selected.length} selected · {view.page.omitted.length} {view.page.omitted.length === 1 ? "documented omission" : "documented omissions"} on this page</p>
      {view.page.selected.length > 0 && <details onToggle={e => { if (!e.currentTarget.open) clearMessage(); }}><summary>Selected messages</summary>
        <ul>{view.page.selected.map(item => <li key={item.id}><code>{item.id}</code>{" "}
          <button type="button" disabled={busy} aria-label={`Read selected message · ${item.id}`}
            onClick={() => openMessage(view, item.id)}>Read message</button></li>)}</ul>
        {message?.kind === "read" && <article aria-label="Verified selected message"><h5>{message.message.role === "user" ? "User" : "Assistant"} · {message.message.id}</h5>
          <pre className="rc-message-body">{message.message.text}</pre></article>}
        {message?.kind === "unavailable" && <p role="status">This message could not be verified with the grant recorded on this page.</p>}
      </details>}
      {view.page.omitted.length > 0 && <details><summary>Omitted source IDs and reasons</summary>
        <ul>{view.page.omitted.map((item, index) => <li key={index}><code>{item.id}</code> · {omissionLabels[item.reason]}</li>)}</ul></details>}
      <p className="rc-muted">Coverage outside the recorded pages is unknown.</p>
      {view.page.previous !== null && <button type="button" disabled={busy} onClick={() => read(view)}>Read previous page</button>}
    </>}
  </details>;
}
