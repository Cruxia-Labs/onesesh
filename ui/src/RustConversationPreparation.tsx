import {EpisodeWorkbenchPanel} from "./EpisodeWorkbenchPanel.tsx";
import {useState} from "react";
import {ContextView} from "./RustContextInspector.tsx";
import {CONVERSATION_CONTEXT_KEY, CONVERSATION_INVESTIGATION_KEY, ConversationJournal, conversationBytes, conversationId,
  validConversationContent, type ConversationInfo, type ConversationSession, type ConversationMessage,
  type ConversationInvestigation, type PreparationRoute} from "./rustConversation.ts";
import {ConversationHttpError, type RustConversationClient, type ConversationResolution, type InvestigationPage, type ContextPage, type ContextListItem} from "./rustConversationApi.ts";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
import {type RustContext} from "./rustContext.ts";

export type PreparationRunner = <T>(operation: (client: RustConversationClient, signal: AbortSignal) => Promise<T>, complete: (value: T) => void) => Promise<void>;
function rememberedId(key: string, generation: string, session: string, investigation?: string): string {
  try {
    const value = JSON.parse(window.localStorage.getItem(key) ?? "null");
    return value?.generation === generation && value.session === session && value.investigation === investigation &&
      conversationId(value.id) ? value.id : "";
  } catch { return ""; }
}
function SavedContexts({info, session, investigation, busy, run, input, clear, show}: {
  info: ConversationInfo; session: ConversationSession; investigation: ConversationInvestigation; busy: boolean;
  run: PreparationRunner; input: string; clear: () => void; show: (value: RustContext) => void;
}) {
  const [page, setPage] = useState<ContextPage | null>(null), [status, setStatus] = useState("");
  function browse(previous?: ContextPage) {
    clear(); setPage(null); setStatus("");
    void run(async (client, signal) => {
      try { return await client.listContexts(info, session, investigation, signal, previous); }
      catch (error) {
        if (error instanceof ConversationHttpError && error.status === 409 && previous)
          return "The lab changed. Browse saved contexts again for the current list.";
        throw error;
      }
    }, result => typeof result === "string" ? setStatus(result) : setPage(result));
  }
  function open(id: string, entry?: Extract<ContextListItem, {accessible: true}>) {
    clear(); setStatus("");
    void run(async (client, signal) => {
      try {
        const value = await client.readContext(info, session, investigation, id, signal);
        if (entry && (value.requestBytes !== entry.requestBytes || conversationBytes(value.manifestText) !== entry.manifestBytes || value.route !== entry.route))
          throw new Error("The saved request differs from the selected entry. Refresh the list.");
        return value;
      } catch (error) {
        if (error instanceof ConversationHttpError && error.status === 404) return null;
        throw error;
      }
    }, result => {
      if (result) show(result);
      else { setPage(null); setStatus("This request is unavailable. Browse saved contexts to check current access."); }
    });
  }
  return <section className="rc-stack" aria-label="Saved requests">
    <h3>Saved requests</h3>
    <div className="rc-controls">
      <button type="button" disabled={busy} onClick={() => browse()}>{page ? "Refresh saved contexts" : "Browse saved contexts"}</button>
      <button type="button" disabled={busy || !conversationId(input)} onClick={() => open(input)}>Read saved context</button>
    </div>
    {status && <p role="status">{status}</p>}
    {page && (page.items.length ? <ul className="rc-investigation-list">{page.items.map(item =>
      <li key={item.sequence}>{item.accessible ? <>
        <button type="button" disabled={busy} onClick={() => open(item.id, item)}>{item.id}</button>
        <small>{item.route === "anthropic_direct" ? "Fable" : "Kimi"} · event {item.sequence} · request {item.requestBytes.toLocaleString()} bytes · manifest {item.manifestBytes.toLocaleString()} bytes</small>
      </> : <span>Event {item.sequence} · request unavailable</span>}</li>)}</ul> : <p>No saved requests in this investigation.</p>)}
    {page?.next != null && <button type="button" disabled={busy} onClick={() => browse(page)}>Older saved contexts</button>}
  </section>;
}
export function RustConversationPreparation({info, session, selected, busy, blocked, run, onResolution, onRouteMessages, onViewMessages, context, onContext, episodeInvalidation, initialEpisode}: {
  info: ConversationInfo; session: ConversationSession; selected: ConversationMessage[]; busy: boolean; blocked: boolean;
  run: PreparationRunner; onResolution: (value: ConversationResolution) => void; context: RustContext | null;
  onRouteMessages: (target: ConversationInvestigation) => void;
  onViewMessages: (investigation: string) => void;
  onContext: (value: RustContext | null) => void;
  episodeInvalidation: number;
  initialEpisode?: EpisodeSnapshot | null;
}) {
  const [investigationInput, setInvestigationInput] = useState(() => initialEpisode?.investigation.id ?? rememberedId(CONVERSATION_INVESTIGATION_KEY, info.generation, session.id));
  const [investigation, setInvestigation] = useState<ConversationInvestigation | null>(initialEpisode?.investigation ?? null), [question, setQuestion] = useState("");
  const [contextInput, setContextInput] = useState("");
  const [directory, setDirectory] = useState<InvestigationPage | null>(null), [listStatus, setListStatus] = useState("");
  const [openedEpisode, setOpenedEpisode] = useState<{value: EpisodeSnapshot; invalidation: number} | null>(
    () => initialEpisode ? {value: initialEpisode, invalidation: episodeInvalidation} : null);
  const [route, setRoute] = useState<PreparationRoute>("anthropic_direct");
  const [sourceLimit, setSourceLimit] = useState("1048576"), [outputLimit, setOutputLimit] = useState("4096");
  const sourceBytes = selected.reduce((total, message) => total + conversationBytes(message.content), 0);
  const limitsValid = /^\d+$/.test(sourceLimit) && /^\d+$/.test(outputLimit) &&
    Number(sourceLimit) >= 1 && Number(sourceLimit) <= 1048576 && Number(outputLimit) >= 1 && Number(outputLimit) <= 65536;
  const journal = () => new ConversationJournal(window.localStorage);
  function remember(key: string, id: string, investigation?: string) {
    try { window.localStorage.setItem(key, JSON.stringify({generation: info.generation, session: session.id, investigation, id})); }
    catch { /* Reopening remains available by entering the displayed ID. No source text is cached here. */ }
  }
  function showInvestigation(value: ConversationInvestigation) {
    setInvestigationInput(value.id); setInvestigation(value);
    setContextInput(rememberedId(CONVERSATION_CONTEXT_KEY, info.generation, session.id, value.id));
    remember(CONVERSATION_INVESTIGATION_KEY, value.id);
  }
  function browse(previous?: InvestigationPage) {
    setDirectory(null); setListStatus("");
    void run(async (client, signal) => {
      try { return await client.listInvestigations(info, session.id, signal, previous); }
      catch (error) {
        if (error instanceof ConversationHttpError && error.status === 404)
          return "The session list is unavailable. You can open an investigation by ID.";
        if (error instanceof ConversationHttpError && error.status === 409 && previous)
          return "The list changed. Browse investigations again to read the current questions.";
        throw error;
      }
    }, result => typeof result === "string" ? setListStatus(result) : setDirectory(result));
  }
  function reopen(id: string) {
    setInvestigation(null); setOpenedEpisode(null); onContext(null);
    void run(async (client, signal) => {
      try { return await client.readEpisode(info, session, id, signal); }
      catch (error) { if (!signal.aborted) setDirectory(null); throw error; }
    }, value => {
      showInvestigation(value.investigation); setOpenedEpisode({value, invalidation: episodeInvalidation});
    });
  }
  function openInvestigation() {
    setInvestigation(null); setOpenedEpisode(null); onContext(null);
    void run((client, signal) => client.readInvestigation(info, session, investigationInput, signal), value => {
      showInvestigation(value);
    });
  }
  function createInvestigation() {
    onContext(null); setOpenedEpisode(null);
    void run((client, signal) => client.createInvestigation(journal(), info, session, investigationInput, question, signal), result => {
      onResolution(result);
      if (result.kind === "committed" && result.pending.command.type === "investigation.create") {
        const payload = result.pending.command.payload;
        showInvestigation({id: payload.investigation_id, session: session.id, question: payload.question, version: 1, mode: "exploration"});
        setDirectory(null);
        setQuestion("");
      }
    });
  }
  function retainContext() {
    if (!investigation) return;
    onContext(null);
    void run((client, signal) => client.retainContext(journal(), info, session, investigation, selected, contextInput,
      route, Number(sourceLimit), Number(outputLimit), signal), onResolution);
  }
  return <section className="rc-preparation" aria-label="Investigation and context preparation">
    <h2>Prepare an investigation</h2>
    <p>Messages stay part of this conversation. Creating an investigation is an explicit choice; topic and focus discussion is not categorized automatically.</p>
    <section className="rc-stack" aria-label="Session investigations">
      <button id="rc-browse-investigations" type="button" disabled={busy} onClick={() => browse()}>{directory ? "Refresh investigations" : "Browse investigations"}</button>
      {listStatus && <p role="status">{listStatus}</p>}
      {directory && (directory.items.length ? <ul className="rc-investigation-list">{directory.items.map(item =>
        <li key={item.id}><button type="button" disabled={busy} onClick={() => reopen(item.id)}>{item.question}</button>
          <small>{item.id} · {item.mode}</small></li>)}</ul> : <p>This session has no investigations.</p>)}
      {directory?.next && <button type="button" disabled={busy} onClick={() => browse(directory)}>Next investigations</button>}
    </section>
    <form className="rc-stack" onSubmit={event => { event.preventDefault(); openInvestigation(); }}>
      <label htmlFor="rc-investigation">Investigation ID</label>
      <div className="rc-controls"><input id="rc-investigation" value={investigationInput} disabled={busy} autoComplete="off"
        onChange={event => { setInvestigationInput(event.target.value); setInvestigation(null); onContext(null); }}/>
        <button type="submit" disabled={busy || !conversationId(investigationInput)}>Open investigation</button></div>
    </form>
    <details className="rc-create-investigation"><summary>Create an investigation</summary>
      <label htmlFor="rc-question">Question to investigate</label>
      <textarea id="rc-question" rows={3} value={question} disabled={busy || blocked} onChange={event => setQuestion(event.target.value)}/>
      <p className="rc-muted">{conversationBytes(question).toLocaleString()} / 65,536 UTF-8 bytes. The question is retained exactly as entered.</p>
      <button type="button" onClick={createInvestigation} disabled={busy || blocked || !conversationId(investigationInput) || !validConversationContent(question)}>
        Create investigation</button>
    </details>
    {investigation && <>
      <div className="rc-open-investigation"><h3>{investigation.id}</h3><p className="rc-message-body">{investigation.question}</p>
        <p className="rc-muted">Belongs to session {session.id}. Opening it changes this view only.</p>
        {session.messageViews && <button type="button" disabled={busy}
          onClick={() => onViewMessages(investigation.id)}>View this investigation’s messages</button>}
        {session.focus && <button type="button" disabled={busy || blocked || session.focus.investigation === investigation.id}
          onClick={() => onRouteMessages(investigation)}>Route new messages here</button>}</div>
      <EpisodeWorkbenchPanel key={investigation.id} info={info} session={session} investigation={investigation}
        busy={busy} blocked={blocked} run={run} onResolution={onResolution} invalidation={episodeInvalidation} opened={openedEpisode}/>
      <h3>Save context without sending</h3>
      <p>Select 1–16 messages using the checkboxes in the transcript. Selected messages are included in their session order, with complete original text.</p>
      <p aria-live="polite">{selected.length} / 16 messages selected; {sourceBytes.toLocaleString()} UTF-8 source bytes.</p>
      {selected.length > 0 && <details><summary>Included message order</summary><ol className="rc-selection-order">
        {selected.map(message => <li key={message.id}>{message.id} · session version {message.insertionVersion}</li>)}</ol></details>}
      <p className="rc-muted">Unselected messages are absent from the request. No evidence inventory or scientific history is included. The saved context does not describe the full lab.</p>
      <div className="rc-preparation-fields">
        <label htmlFor="rc-route">Request format</label><select id="rc-route" value={route} disabled={busy}
          onChange={event => setRoute(event.target.value as PreparationRoute)}>
          <option value="anthropic_direct">Fable · Anthropic format</option>
          <option value="openrouter_inferencenet">Kimi · OpenRouter / InferenceNet format</option>
        </select>
        <label htmlFor="rc-source-limit">Source-byte limit (1–1,048,576)</label><input id="rc-source-limit" inputMode="numeric"
          value={sourceLimit} disabled={busy} onChange={event => setSourceLimit(event.target.value)}/>
        <label htmlFor="rc-output-limit">Output-token limit (1–65,536)</label><input id="rc-output-limit" inputMode="numeric"
          value={outputLimit} disabled={busy} onChange={event => setOutputLimit(event.target.value)}/>
        <label htmlFor="rc-context">Saved context ID</label><input id="rc-context" autoComplete="off" value={contextInput} disabled={busy}
          onChange={event => { setContextInput(event.target.value); onContext(null); }}/>
      </div>
      <p className="rc-muted">These limits describe the prepared request. Provider availability and live parameter support have not been checked.</p>
      <div className="rc-controls"><button type="button" onClick={retainContext}
        disabled={busy || blocked || !conversationId(contextInput) || !limitsValid || selected.length < 1 || selected.length > 16 || sourceBytes > Number(sourceLimit)}>
        Save unsent context</button></div>
      <p className="rc-muted">Saving retains a request and its source record. It does not contact a model or authorize a later send. A saved context stays unchanged when later messages are added.</p>
      <SavedContexts key={`${investigation.id}:${episodeInvalidation}`} info={info} session={session} investigation={investigation}
        busy={busy} run={run} input={contextInput} clear={() => onContext(null)}
        show={value => {
          setContextInput(value.id); onContext(value); remember(CONVERSATION_CONTEXT_KEY, value.id, investigation.id);
        }}/>
    </>}
    {context && investigation && context.investigation === investigation.id && context.session === session.id && <div className="rc-saved-context"><p className="rc-unsent" role="status">Saved context · unsent</p>
      <ContextView key={`${context.id}:${context.requestSha}`} value={context}/></div>}
  </section>;
}
