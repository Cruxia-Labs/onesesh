import {useEffect, useRef, useState, type FormEvent} from "react";
import {RustReadCoordinator} from "./rustApi.ts";
import {ConversationJournal, CONVERSATION_PENDING_KEY, CONVERSATION_SESSION_KEY, conversationId, conversationBytes,
  CONVERSATION_CONTEXT_KEY, CONVERSATION_INVESTIGATION_KEY, conversationCommandSession,
  conversationReceiptReference, RECEIPT_REFERENCE_LIMIT,
  extendConversationMessages, validConversationContent, type ConversationInfo, type ConversationSession,
  type ConversationMessage, type ConversationInvestigation, type PendingConversation} from "./rustConversation.ts";
import {RustConversationClient, conversationError, type ConversationResolution} from "./rustConversationApi.ts";
import {RustConversationPreparation} from "./RustConversationPreparation.tsx";
import {OlmoSetupPanel} from "./OlmoSetupPanel.tsx";
import {OlmoCheckpointPanel} from "./OlmoCheckpointPanel.tsx";
import {type RustContext} from "./rustContext.ts";
import type {EpisodeLink} from "./episodeLink.ts";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
import {historyTitle, selectContextMessage, type HistoryDirection, type MessageHistory, type MessageView} from "./sessionMessageHistory.ts";
import {MessageTopicPalette} from "./MessageTopicPalette.tsx";

function composerKey(generation: string, session: string, investigation: string | null | undefined) {
  return JSON.stringify(investigation === undefined ? [generation, session] : [generation, session, investigation]);
}

export function RustConversation({link = null}: {link?: EpisodeLink | null} = {}) {
  const checkpointView = link?.view === "checkpoints";
  const coordinator = useRef(new RustReadCoordinator()), operationEpoch = useRef(0), storageReadEpoch = useRef(0);
  const client = useRef<RustConversationClient | null>(null), inFlight = useRef(false);
  const [token, setToken] = useState(""), [info, setInfo] = useState<ConversationInfo | null>(null);
  const [sessionInput, setSessionInput] = useState(""), [session, setSession] = useState<ConversationSession | null>(null);
  const [linkedEpisode, setLinkedEpisode] = useState<EpisodeSnapshot | null>(null);
  const [messages, setMessages] = useState<ConversationMessage[]>([]), [cursor, setCursor] = useState(0), [hasMore, setHasMore] = useState(false);
  const [messageView, setMessageView] = useState<MessageView | null>(null), [history, setHistory] = useState<MessageHistory | null>(null);
  const [historyDirection, setHistoryDirection] = useState<HistoryDirection>("oldest");
  const [historyError, setHistoryError] = useState("");
  const [drafts, setDrafts] = useState<Map<string, string>>(() => new Map());
  const [pending, setPending] = useState<PendingConversation | null>(null);
  const destination = info && session ? composerKey(info.generation, session.id, session.focus?.investigation) : undefined;
  const draft = destination ? drafts.get(destination) ?? "" : "";
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [notice, setNotice] = useState("");
  const [storageError, setStorageError] = useState("");
  const [receiptReference, setReceiptReference] = useState(""), [receiptStatus, setReceiptStatus] = useState("");
  const [episodeInvalidation, setEpisodeInvalidation] = useState(0);
  const [topicRevision,setTopicRevision] = useState(0);
  const [selectedMessages, setSelectedMessages] = useState<ConversationMessage[]>([]), [context, setContext] = useState<RustContext | null>(null);
  const journal = () => new ConversationJournal(window.localStorage);
  function editDraft(content: string) {
    if (!destination) return;
    setDrafts(current => {
      const updated = new Map(current);
      if (content) updated.set(destination, content);
      else updated.delete(destination);
      return updated;
    });
  }
  function showAllMessages() { setMessageView(null); setHistory(null); setHistoryDirection("oldest"); setHistoryError(""); }
  function clearTranscript(keepSelection = false) {
    setSession(null); setLinkedEpisode(null); setMessages([]); setCursor(0); setHasMore(false); setContext(null); showAllMessages();
    if (!keepSelection) setSelectedMessages([]);
  }
  function disconnect() {
    operationEpoch.current += 1; storageReadEpoch.current += 1; coordinator.current.cancel(); client.current = null; inFlight.current = false;
    setToken(""); setInfo(null); clearTranscript(); setSessionInput(""); setDrafts(new Map()); setPending(null);
    setBusy(false); setError(""); setNotice(""); setStorageError("");
    setReceiptReference(""); setReceiptStatus("");
  }
  async function pendingFromStorage() {
    if (checkpointView) return null;
    const connection = client.current, revision = ++storageReadEpoch.current;
    try { const value = await journal().read(); if (revision === storageReadEpoch.current && connection && client.current === connection) { setPending(value); setStorageError(""); } return value; }
    catch { if (revision === storageReadEpoch.current && connection && client.current === connection) setStorageError("The saved command cannot be read or verified. Recording is disabled. Preserve this browser's storage for recovery."); return null; }
  }
  useEffect(() => {
    const hide = () => disconnect();
    const storage = (event: StorageEvent) => {
      if (event.key === CONVERSATION_PENDING_KEY && client.current) void pendingFromStorage();
    };
    window.addEventListener("pagehide", hide); window.addEventListener("storage", storage);
    return () => { coordinator.current.cancel(); client.current = null; window.removeEventListener("pagehide", hide); window.removeEventListener("storage", storage); };
  }, []);
  async function connect(event: FormEvent) {
    event.preventDefault(); if (inFlight.current) return;
    const epoch = ++operationEpoch.current; inFlight.current = true; setBusy(true); setError(""); setNotice(""); clearTranscript();
    const proposed = token; setToken(""); client.current = null; setInfo(null);
    try {
      const candidate = new RustConversationClient(proposed);
      const result = await coordinator.current.run(signal => candidate.info(signal));
      if (!result.current) return;
      if (link && link.generation !== result.value.generation) {
        setError(`This episode link requires generation ${link.generation}. This lab is generation ${result.value.generation}.`);
        return;
      }
      client.current = candidate; setInfo(result.value);
      const saved = await pendingFromStorage();
      if (epoch !== operationEpoch.current) return;
      if (link) setSessionInput(link.session);
      else if (saved?.generation === result.value.generation) setSessionInput(conversationCommandSession(saved.command));
      else {
        try {
          const selected = JSON.parse(window.localStorage.getItem(CONVERSATION_SESSION_KEY) ?? "null");
          setSessionInput(selected?.generation === result.value.generation && conversationId(selected?.id) ? selected.id : "");
        } catch { setSessionInput(""); }
      }
      setNotice(link ? "Connected. Open the linked episode to read its current findings."
        : "Connected. Open your retained session to continue reading.");
    } catch (cause) { if (epoch === operationEpoch.current) setError(conversationError(cause)); }
    finally { if (epoch === operationEpoch.current) { inFlight.current = false; setBusy(false); } }
  }
  async function readSession(id: string, append = false, openLink = false) {
    if (!info || !client.current || inFlight.current) return;
    const active = client.current, expected = info, previous = append ? messages : [], after = append ? cursor : 0;
    const epoch = ++operationEpoch.current; inFlight.current = true; setBusy(true); setError(""); setNotice(""); if (!append) clearTranscript(session?.id === id);
    try {
      const result = await coordinator.current.run(async signal => {
        const transcript = await active.readSession(expected, id, after, signal);
        const episode = openLink && link && link.session === id && link.generation === transcript.info.generation
          ? await active.readEpisode(transcript.info, transcript.session, link.investigation, signal, link.execution) : null;
        return {...transcript, episode};
      });
      if (!result.current) return;
      const rows = extendConversationMessages(previous, result.value.page.items);
      setInfo(result.value.info); setSession(result.value.session); setMessages(rows);
      if (!append) setLinkedEpisode(result.value.episode);
      setCursor(result.value.page.nextCursor); setHasMore(result.value.page.hasMore);
      try { window.localStorage.setItem(CONVERSATION_SESSION_KEY, JSON.stringify({generation: expected.generation, id})); }
      catch { setNotice("Session opened. This browser could not remember the session selection."); }
    } catch (cause) { if (epoch === operationEpoch.current) { clearTranscript(); setError(conversationError(cause)); } }
    finally { if (epoch === operationEpoch.current) { inFlight.current = false; setBusy(false); } }
  }
  function showMessageHistory(view: MessageView, previous?: MessageHistory, direction: HistoryDirection = previous?.direction ?? "oldest") {
    if (!info || !session?.messageViews || inFlight.current) return;
    setMessageView(view); setHistoryDirection(direction); setHistoryError("");
    if (!previous) setHistory(null);
    void runPreparation(async (active, signal) => {
      try { return await active.readMessageHistory(info, session, view, signal, previous, direction); }
      catch (cause) { return {error: conversationError(cause)}; }
    }, result => {
      if ("error" in result) { setHistoryError(result.error); return; }
      setHistory(result.history); setInfo(result.info);
      setSession(current => current?.id === session.id ? {...current, version: result.sessionVersion} : current);
    });
  }
  function showResolution(result: ConversationResolution) {
    if (result.kind === "committed") {
      setPending(null);
      if (result.pending.command.type === "session.create") {
        setSessionInput(result.pending.command.payload.session_id);
        setNotice("Session created and receipt verified. Open the session to begin.");
      } else if (result.pending.command.type === "message.append") {
        if (session?.id === result.pending.command.payload.session_id) clearTranscript();
        const recordedContent = result.pending.command.payload.content;
        const recordedDestination = composerKey(result.pending.generation, result.pending.command.payload.session_id, result.pending.routingInvestigation);
        setDrafts(current => {
          if (current.get(recordedDestination) !== recordedContent) return current;
          const updated = new Map(current);
          updated.delete(recordedDestination);
          return updated;
        });
        setNotice("Message recorded and receipt verified. Open or refresh this session to read its retained messages.");
      } else if (result.pending.command.type === "session.set_focus") {
        const id = result.pending.command.payload.session_id, focus = result.focus;
        if (focus) setSession(current => current?.id === id ? {...current,focus} : current);
        setNotice(focus && focus.version > result.receipt.outcome.version ?
          "Routing receipt verified. A later change set the current destination." : "Message routing saved and receipt verified.");
      } else if (result.pending.command.type === "message.set_topic") {
        setTopicRevision(n => n+1);
        setNotice(`Topic ${result.pending.command.payload.label === null ? "dismissed" : "saved"}. Version ${result.receipt.outcome.version} and its receipt verified.`);
      } else if (result.pending.command.type === "episode.record_followup_question") {
        setEpisodeInvalidation(value => value + 1);
        setNotice(result.followupContent === "unavailable" ?
          "The matching receipt confirms your follow-up question was recorded. Its current scoped content is unavailable. The saved command is resolved; it will not be sent again. Read the episode again for current access and action state." :
          "Follow-up question recorded; its receipt and scoped retained record were verified. Read the episode again for current action state. This does not establish scientific completion.");
      } else {
        const command = result.pending.command, isContext = command.type === "context.retain";
        const id = command.type === "context.retain" ? command.payload.context_id : command.payload.investigation_id;
        setNotice(isContext ? "Context saved, unsent. Its receipt, request, source record and original messages were verified." :
          "Investigation created and receipt verified. Choose the messages to include in an unsent context.");
        try { window.localStorage.setItem(isContext ? CONVERSATION_CONTEXT_KEY : CONVERSATION_INVESTIGATION_KEY,
          JSON.stringify({generation: result.pending.generation, session: conversationCommandSession(command),
            investigation: command.type === "context.retain" ? command.payload.investigation_id : undefined, id})); }
        catch { setNotice(`Record ${id} was verified. This browser could not remember its ID for reopening.`); }
        if (result.context && session?.id === result.context.session) setContext(result.context);
      }
    } else {
      setPending(result.pending);
      setNotice(result.kind === "rejected" ? "The lab rejected this command before committing it. Acknowledge the rejection before a deliberate new attempt." : result.message);
    }
  }
  async function runPreparation<T>(operation: (active: RustConversationClient, signal: AbortSignal) => Promise<T>, complete: (value: T) => void) {
    if (!info || !client.current || inFlight.current) return;
    const active = client.current, epoch = ++operationEpoch.current;
    inFlight.current = true; setBusy(true); setError(""); setNotice("");
    try {
      const result = await coordinator.current.run(signal => operation(active, signal));
      if (result.current) { complete(result.value); await pendingFromStorage(); }
    } catch (cause) {
      if (epoch === operationEpoch.current) { setContext(null); setEpisodeInvalidation(value => value + 1); setError(conversationError(cause)); await pendingFromStorage(); }
    } finally { if (epoch === operationEpoch.current) { inFlight.current = false; setBusy(false); } }
  }
  async function write(create: boolean) {
    if (!info || !client.current || inFlight.current || storageError || pending || (!create && !session)) return;
    const epoch = ++operationEpoch.current; inFlight.current = true; setBusy(true); setError(""); setNotice("");
    setContext(null);
    const active = client.current, expected = info, target = create ? sessionInput : session!, content = create ? undefined : draft;
    let committed = false;
    try {
      const result = await coordinator.current.run(signal => active.submit(journal(), expected, target, content, signal));
      if (result.current) { committed = result.value.kind === "committed"; showResolution(result.value); await pendingFromStorage(); }
    } catch (cause) { if (epoch === operationEpoch.current) { setError(conversationError(cause)); await pendingFromStorage(); } }
    finally { if (epoch === operationEpoch.current) { inFlight.current = false; setBusy(false); } }
    if (committed && epoch === operationEpoch.current && client.current === active) {
      await readSession(typeof target === "string" ? target : target.id);
      if (client.current === active) setNotice(create ? "Session created and receipt verified." : "Message recorded and receipt verified.");
    }
  }
  function routeMessages(target: ConversationInvestigation | null) {
    if (!info || !session?.focus || pending || storageError) return;
    void runPreparation((active,signal) => active.setFocus(journal(), info, session, target, signal), showResolution);
  }
  async function recover(acknowledge = false) {
    if (!info || !client.current || inFlight.current) return;
    setEpisodeInvalidation(value => value + 1);
    const epoch = ++operationEpoch.current; inFlight.current = true; setBusy(true); setError(""); setNotice("");
    setContext(null);
    const active = client.current, expected = info;
    try {
      const result = await coordinator.current.run(async signal => {
        if (acknowledge) { await active.acknowledgeRejection(journal(), expected, signal); return null; }
        return active.resolve(journal(), expected, signal);
      });
      if (result.current) {
        if (result.value) showResolution(result.value);
        else { setPending(null); setNotice("Rejection acknowledged. Its exact command evidence remains in this browser. Refresh before making a new attempt."); }
        await pendingFromStorage();
      }
    } catch (cause) { if (epoch === operationEpoch.current) setError(conversationError(cause)); }
    finally { if (epoch === operationEpoch.current) { inFlight.current = false; setBusy(false); } }
  }
  const pendingMatches = !!info && pending?.generation === info.generation && pending?.storeSchema === info.schema_version;
  const displayedMessages = messageView ? history?.items ?? [] : messages;
  const selectedLink = link !== null && link.session === sessionInput;
  function inspectReceipt(event: FormEvent) {
    event.preventDefault();
    if (busy || !receiptReference.trim()) return;
    setReceiptStatus("");
    void runPreparation(async (active, signal) => {
      try {
        const result = await active.inspectReceiptReference(receiptReference, signal);
        return result.kind === "found"
          ? `Matching receipt for ${result.commandId} at event ${result.sequence}. Check the affected record separately.`
          : "No matching receipt was found. The outcome remains unresolved.";
      } catch (cause) { return conversationError(cause); }
    }, setReceiptStatus);
  }
  return <main className="rust-conversation">
    <header className="app-header"><div className="identity"><span className="lab-mark" aria-hidden="true"><i/><i/><i/></span>
      <div><h1>{checkpointView ? "Research episode" : "1sesh conversation"}</h1>
        {!checkpointView && <p>Your retained messages, in one session.</p>}</div></div>
      {info && <button type="button" onClick={disconnect}>Disconnect</button>}
    </header>
    <div className="rc-workspace">
      <aside className="rc-sidebar" aria-label="Connection and session">
        {!info ? <form onSubmit={connect} className="rc-stack"><h2>Connect to the lab</h2>
          <label htmlFor="rc-token">Session token</label><input id="rc-token" type="password" autoComplete="off" value={token}
            onChange={event => setToken(event.target.value)} disabled={busy}/>
          <button type="submit" disabled={!token.trim() || busy}>{busy ? "Connecting…" : "Connect"}</button>
          <p className="rc-muted">The token stays in page memory. Enter it again after a reload.</p>
          {link && <a href="/rust-conversation/">Open the workbench without the link</a>}
        </form> : checkpointView && link ? <div className="rc-stack"><h2>Selected investigation</h2>
          <button type="button" disabled={busy} onClick={() => {
            setLinkedEpisode(null);
            void runPreparation((active, signal) => active.readEpisode(info, {id: link.session}, link.investigation, signal), setLinkedEpisode);
          }}>{linkedEpisode ? "Refresh episode" : "Open linked episode"}</button>
          <details><summary>Episode reference</summary><p>{link.investigation}</p></details>
        </div> : <div className="rc-stack"><h2>Your session</h2>
          <form onSubmit={event => { event.preventDefault(); void readSession(sessionInput, false, selectedLink); }} className="rc-stack">
            <label htmlFor="rc-session">Retained session ID</label>
            <input id="rc-session" autoComplete="off" value={sessionInput} disabled={busy}
              onChange={event => { setSessionInput(event.target.value); clearTranscript(); setNotice(""); }}/>
            <button type="submit" disabled={busy || !conversationId(sessionInput)}>{selectedLink ? "Open linked episode" : "Open session"}</button>
          </form>
          <details><summary>Create a session</summary><p>Use the ID above for a new persistent session.</p>
            <button type="button" disabled={busy || !conversationId(sessionInput) || !!pending || !!storageError} onClick={() => void write(true)}>Create session</button></details>
          <details><summary>Connected lab</summary><dl><dt>Generation</dt><dd>{info.generation}</dd><dt>Storage schema</dt><dd>{info.schema_version}</dd></dl></details>
          <details><summary>Check a shared receipt reference</summary>
            <form className="rc-stack" onSubmit={inspectReceipt}>
              <label htmlFor="rc-receipt-reference">Receipt reference</label>
              <textarea id="rc-receipt-reference" rows={4} maxLength={RECEIPT_REFERENCE_LIMIT} autoComplete="off"
                value={receiptReference} disabled={busy}
                onChange={event => { setReceiptReference(event.target.value); setReceiptStatus(""); }}/>
              <button type="submit" disabled={busy || !receiptReference.trim()}>Look up receipt</button>
              {receiptStatus && <p role="status">{receiptStatus}</p>}
            </form>
          </details>
        </div>}
      </aside>
      <section className="rc-main" aria-label="Conversation">
        {!checkpointView && <div className="rc-purpose"><p>Record messages and prepare an investigation’s context. No model response is requested.</p></div>}
        {error && <p className="rc-error" role="alert">{error}</p>}
        {storageError && <p className="rc-error" role="alert">{storageError}</p>}
        {notice && <p className="rc-notice" role="status">{notice}</p>}
        {info && !checkpointView && <OlmoSetupPanel key={`${info.generation}:${info.head}`} info={info} busy={busy} run={runPreparation}/>}
        {info && pending && <section className="rc-pending" aria-label="Saved command">
          <h2>{pending.rejection ? "Command rejected" : "Command awaiting confirmation"}</h2>
          <p>{{"session.create": "Create session", "message.append": "Record message", "investigation.create": "Create investigation", "context.retain": "Save unsent context",
            "session.set_focus": "Change message routing", "message.set_topic":"Change a message topic", "episode.record_followup_question": "Record follow-up question"}[pending.command.type]} in {conversationCommandSession(pending.command)}.</p>
          <p>{pending.rejection ? `The lab returned ${pending.rejection.category.replace("_", " ")} (${pending.rejection.status}). This request was not committed.` :
            "The exact command is saved in this browser. Receipt lookup is the only recovery action; no message is sent again."}</p>
          {!pendingMatches && <p>Reconnect to generation {pending.generation} to resolve this command. Other sessions remain readable.</p>}
          <button type="button" disabled={busy || !pendingMatches} onClick={() => void recover(!!pending.rejection)}>
            {pending.rejection ? "Acknowledge rejection" : "Check receipt"}</button>
          {!pending.rejection && <details><summary>Share a receipt reference</summary>
            <p>Copy this reference for another authorized operator to look up. Keep the original browser journal.</p>
            <pre tabIndex={0}>{conversationReceiptReference(pending)}</pre>
          </details>}
          <details><summary>Exact saved command</summary><dl><dt>Command ID</dt><dd>{pending.command.command_id}</dd><dt>Request SHA-256</dt><dd>{pending.requestHash}</dd>
            <dt>Generation</dt><dd>{pending.generation}</dd></dl><pre tabIndex={0}>{pending.requestJson}</pre></details>
        </section>}
        {checkpointView ? linkedEpisode && <section aria-label="Selected investigation">
          <h2>{linkedEpisode.investigation.question}</h2>
          <OlmoCheckpointPanel key={`${linkedEpisode.head}:${episodeInvalidation}`} episode={linkedEpisode} busy={busy} run={runPreparation}/>
        </section> : session ? <>
          <header className="rc-session-heading"><div><h2>{session.id}</h2><p className="rc-muted">Session version {session.version}</p></div>
            <button type="button" disabled={busy} onClick={() => messageView ? showMessageHistory(messageView, undefined, historyDirection) : void readSession(session.id)}>Refresh messages</button></header>
          {session.messageViews && <section className="rc-stack" id="rc-message-views" tabIndex={-1} aria-label="Message views">
            <div className="rc-controls">
              <button type="button" disabled={busy} aria-pressed={!messageView} onClick={showAllMessages}>All messages</button>
              <button type="button" disabled={busy} aria-pressed={messageView?.kind === "general"} onClick={() => showMessageHistory({kind:"general"})}>General conversation messages</button>
              <button type="button" disabled={busy} aria-pressed={messageView?.kind === "legacy"} onClick={() => showMessageHistory({kind:"legacy"})}>Messages without recorded routing</button>
              <button type="button" disabled={busy}
                onClick={() => document.getElementById("rc-browse-investigations")?.focus()}>Choose an investigation</button>
            </div>
            {messageView && <h3>{historyTitle(messageView)}</h3>}
            {messageView && session.recentMessageViews && <div className="rc-controls">
              <button type="button" disabled={busy} onClick={() => showMessageHistory(messageView, undefined, historyDirection === "latest" ? "oldest" : "latest")}>
                {historyDirection === "latest" ? "Show earliest messages" : "Show latest messages"}</button>
            </div>}
            {historyError && <p role="alert">{historyError} Refresh messages to read this view again.</p>}
          </section>}
          <ol className="rc-transcript" aria-label="Retained messages">{displayedMessages.map(message => <li key={message.id}>
            <article><header><span>Recorded message</span><span className="rc-muted">Session version {message.insertionVersion}</span></header>
              {message.routing ? <p className="rc-muted">{message.routing.investigation === null ? "General conversation" : `Investigation ${message.routing.investigation}`}</p> :
                session.messageViews && <p className="rc-muted">No recorded routing</p>}
              <p className="rc-message-body">{message.content}</p><details><summary>Message identity</summary><p>{message.id}</p></details>
              <label className="rc-message-select"><input type="checkbox" checked={selectedMessages.some(row => row.id === message.id)}
                disabled={busy || (selectedMessages.length >= 16 && !selectedMessages.some(row => row.id === message.id))}
                onChange={event => { const checked = event.target.checked; setSelectedMessages(rows => selectContextMessage(rows, message, checked)); }}/>
                Include in context · {message.id}</label>
            </article></li>)}</ol>
          {displayedMessages.length === 0 && (!messageView || history) && <p className="rc-empty">
            {messageView ? "No messages match this view." : "This session has no retained messages yet."}</p>}
          {messageView ? history?.hasMore && <button className="rc-more" type="button" disabled={busy}
            onClick={() => showMessageHistory(messageView, history)}>{history.direction === "latest" ? "Load earlier messages" : "Load more filtered messages"}</button> :
            hasMore && <button className="rc-more" type="button" disabled={busy} onClick={() => void readSession(session.id, true)}>Load more retained messages</button>}
          {(!messageView || history) && <p className="rc-muted rc-count">{displayedMessages.length} messages shown.</p>}
          {info && client.current && <MessageTopicPalette key={`${info.generation}:${session.id}:${messageView ? historyTitle(messageView) : "all"}`}
            generation={info.generation} client={client.current} supported={session.messageTopics === true} messages={displayedMessages}
            directorSupported={session.directorProposals===true} investigation={messageView?.kind==="investigation"?messageView.investigation:undefined}
            blocked={busy || !!pending || !!storageError} revision={topicRevision} onSave={(topic,label) => {
              if (!pending && !storageError) void runPreparation(async (active,signal) => {
                try { return {resolution:await active.setMessageTopic(journal(),info,session,topic,label,signal)}; }
                catch (cause) { return {error:conversationError(cause)}; }
              }, result => { if (result.resolution) showResolution(result.resolution); else setError(result.error); });
            }}/>}
          <form className="rc-composer" onSubmit={event => { event.preventDefault(); void write(false); }}>
            {session.focus && <section aria-label="Message routing">
              <p>{session.focus.investigation === null ? "New messages go to the general conversation." : `New messages go to ${session.focus.investigation}.`}</p>
              {session.focus.investigation !== null && <button type="button" disabled={busy || !!pending || !!storageError}
                onClick={() => routeMessages(null)}>Route to general conversation</button>}
            </section>}
            <label htmlFor="rc-message">Your message</label><textarea id="rc-message" rows={5} value={draft} disabled={busy || !!pending || !!storageError}
              onChange={event => editDraft(event.target.value)}/>
            <div className="rc-compose-actions"><p className="rc-muted">{conversationBytes(draft).toLocaleString()} / 65,536 UTF-8 bytes</p>
              <button type="submit" disabled={busy || !!pending || !!storageError || !validConversationContent(draft)}>Record message</button></div>
            <p className="rc-muted">Switch back to a message destination to resume its draft. Disconnecting or reloading clears unsent drafts. Pending submissions are saved in this browser for recovery.</p>
          </form>
          <RustConversationPreparation key={`${info!.generation}:${session.id}`} info={info!} session={session}
            initialEpisode={linkedEpisode}
            selected={selectedMessages} onViewMessages={id => {
              showMessageHistory({kind:"investigation", investigation:id});
              document.getElementById("rc-message-views")?.focus();
            }} busy={busy} blocked={!!pending || !!storageError}
            run={runPreparation} onResolution={showResolution} onRouteMessages={routeMessages} context={context} onContext={setContext} episodeInvalidation={episodeInvalidation}/>
        </> : <p className="rc-empty">{info ? "Open a retained session, or create one to begin recording messages." : "Connect to read or continue your session."}</p>}
        {busy && <p role="status" className="rc-muted">{pending ? "Checking the saved command…" : "Working with the retained session…"}</p>}
      </section>
    </div>
  </main>;
}
