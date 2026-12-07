import { useEffect, useRef, useState } from "react";
import { getRustContext, getRustInfo, RustReadCoordinator, rustReadMessage } from "./rustApi.ts";
import { validId, type RustContext, type RustInfo, type RustSource } from "./rustContext.ts";

type ReadState = {phase: "idle" | "loading"} | {phase: "error"; message: string} | {phase: "ready"; value: RustContext};
const groupName: Record<string, string> = {intent_constraints: "Intent and constraints", evidence: "Evidence",
  prior_work: "Prior work", assumptions: "Assumptions", open_questions: "Open questions"};
const count = (value: number) => value.toLocaleString("en-US");
const sourceLabel = (source: RustSource) => source.id.startsWith("message:") ? "Conversation message" : groupName[source.group];

export function SourceBody({source}: {source: RustSource}) {
  return <article className="rust-source-body" aria-label="Selected source">
    <h3>{source.id}</h3>
    <p>{sourceLabel(source)} · {count(source.bytes)} original UTF-8 bytes</p>
    <dl><dt>Source SHA-256</dt><dd className="rust-digest">{source.sha256}</dd></dl>
    {source.content === null ? <p className="rust-notice">This source was omitted. Its body was not supplied in this request.</p> :
      <pre tabIndex={0} aria-label="Source text">{source.content}</pre>}
    {source.occurrences.length > 0 && <details><summary>Recorded placement</summary>
      {source.occurrences.map((occurrence, index) => <dl key={index}>
        <dt>Request location</dt><dd>{occurrence.request_jsonpath}</dd>
        <dt>Within the content envelope</dt><dd>{occurrence.content_jsonpath}</dd>
        <dt>Encoded occurrence</dt><dd>{count(occurrence.encoded_value_bytes)} bytes</dd>
      </dl>)}
      <p>Occurrence sizes are not additive prompt contributions or token counts.</p>
    </details>}
  </article>;
}

export function ContextView({value}: {value: RustContext}) {
  const [selected, setSelected] = useState(value.sources[0]?.id ?? "");
  const source = value.sources.find(item => item.id === selected);
  const selectedCount = value.sources.filter(item => item.selected).length;
  return <section aria-label="Retained context" className="rust-context-view">
    <header className="rust-context-heading">
      <div><h2>{value.id}</h2><p>{value.model} via {value.route === "anthropic_direct" ? "direct Anthropic" : "OpenRouter / InferenceNet only"}</p></div>
      <span className="read-only">Read-only preparation</span>
    </header>
    <p className="rust-notice">This record shows what was prepared. It does not establish delivery, model attention or use. Later execution is not reported by this view.</p>
    <dl className="rust-context-summary">
      <div><dt>Investigation</dt><dd>{value.investigation}</dd></div>
      <div><dt>Human session</dt><dd>{value.session}</dd></div>
      <div><dt>Input cutoff</dt><dd>Session version {value.cutoff}</dd></div>
      <div><dt>Scientific history</dt><dd>{value.scientificHead ? `Version ${value.scientificHead.version}` : "Not included in this preparation"}</dd></div>
    </dl>
    <div className="rust-source-layout">
      <section className="rust-source-inventory" aria-label="Source inventory">
        <h3>Sources</h3>
        <p>{selectedCount} selected; {value.sources.length - selectedCount} omitted</p>
        <p className="rust-small">Available means present in the declared inventory. It does not mean the entire lab corpus was searched.</p>
        <ul>{value.sources.map(item => <li key={item.id}>
          <button type="button" aria-pressed={selected === item.id} onClick={() => setSelected(item.id)}>
            <span>{item.id}</span><small>{sourceLabel(item)} · {count(item.bytes)} bytes</small>
            <small>{item.selected ? item.pinned ? "Selected · pinned" : "Selected" :
              item.omission === "explicitly_excluded" ? "Omitted · explicitly excluded" : "Omitted · not selected"}</small>
          </button>
        </li>)}</ul>
      </section>
      {source && <SourceBody source={source}/>}
    </div>
    <section aria-label="Retained policy" className="rust-policy">
      <h3>Policy at preparation</h3>
      <p>{count(value.sourceBytes)} selected source bytes out of a {count(value.maxSourceBytes)}-byte limit. Output limit: {count(value.maxOutputTokens)} tokens. Originals only; no transformations or truncation.</p>
      <p>Material order: {value.orderedIds.length ? value.orderedIds.join(" → ") : "No evidence materials selected; owner messages remain included."}</p>
      <p className="rust-small">Selecting a row changes this view only. It does not change context, focus, permissions or execution.</p>
    </section>
    <details className="rust-exact-request"><summary>Exact prepared request · {count(value.requestBytes)} bytes</summary>
      <p>The original retained UTF-8 string was checked against its recorded size and SHA-256. This is a fresh request, with no private provider continuation.</p>
      <pre tabIndex={0} aria-label="Exact request text">{value.requestText}</pre>
    </details>
    <details className="rust-bindings"><summary>Identity and limits</summary>
      <dl><dt>Request SHA-256</dt><dd className="rust-digest">{value.requestSha}</dd>
        <dt>Manifest SHA-256</dt><dd className="rust-digest">{value.manifestSha}</dd>
        <dt>Context record version</dt><dd>{value.version}</dd>
        {value.scientificHead && <><dt>Scientific history SHA-256</dt><dd className="rust-digest">{value.scientificHead.sha256}</dd></>}
      </dl>
      <ul>{value.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
      <p>Access was checked for this read. Refresh to check current access; the inspector does not continuously monitor grants.</p>
    </details>
  </section>;
}

export function RustContextInspector() {
  const coordinator = useRef(new RustReadCoordinator());
  const token = useRef("");
  const [tokenInput, setTokenInput] = useState("");
  const [contextId, setContextId] = useState("");
  const [info, setInfo] = useState<RustInfo | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [connectionError, setConnectionError] = useState("");
  const [readState, setReadState] = useState<ReadState>({phase: "idle"});
  function clear() {
    coordinator.current.cancel(); token.current = ""; setInfo(null); setTokenInput("");
    setReadState({phase: "idle"}); setConnecting(false); setConnectionError("");
  }
  useEffect(() => {
    const onHide = () => clear();
    window.addEventListener("pagehide", onHide);
    return () => { coordinator.current.cancel(); token.current = ""; window.removeEventListener("pagehide", onHide); };
  }, []);
  async function connect(event: React.FormEvent) {
    event.preventDefault(); coordinator.current.cancel(); setReadState({phase: "idle"}); setInfo(null);
    token.current = ""; setConnectionError(""); setConnecting(true);
    const proposed = tokenInput; setTokenInput("");
    try {
      const result = await coordinator.current.run(signal => getRustInfo(proposed, signal));
      if (!result.current) return;
      token.current = proposed; setInfo(result.value); setConnecting(false);
    } catch (error) { setConnecting(false); setConnectionError(rustReadMessage(error)); }
  }
  async function inspect(event: React.FormEvent) {
    event.preventDefault(); if (!info) return;
    setReadState({phase: "loading"});
    const id = contextId, generation = info.generation, credential = token.current;
    try {
      const result = await coordinator.current.run(signal => getRustContext(credential, id, generation, signal));
      if (result.current) setReadState({phase: "ready", value: result.value});
    } catch (error) { setReadState({phase: "error", message: rustReadMessage(error)}); }
  }
  return <main className="rust-inspector">
    <header className="app-header"><div className="identity">
      <span className="lab-mark" aria-hidden="true"><i/><i/><i/></span>
      <div><h1>1sesh context inspector</h1><p>Inspect the sources behind a retained preparation.</p></div>
    </div><span className="read-only">Read-only</span></header>
    <section className="rust-connection" aria-label="Lab connection">
      <div><h2>Connect to the lab</h2><p>Use the token for this private lab and a retained context ID. These reads cannot launch or repair work.</p></div>
      <div>{info ? <><p role="status">Connected to <span className="rust-digest">{info.generation}</span></p>
        <p className="rust-small">Storage schema {info.schema_version}; observed sequence {info.sequence}.</p>
        <button type="button" onClick={clear}>Disconnect and clear</button></> :
        <form onSubmit={connect}>
          <label htmlFor="rust-token">Session token</label>
          <div className="rust-control-row"><input id="rust-token" type="password" autoComplete="off" value={tokenInput}
            onChange={event => { coordinator.current.cancel(); setConnecting(false); setConnectionError(""); setTokenInput(event.target.value); }}/>
            <button type="submit" disabled={!tokenInput.trim() || connecting}>{connecting ? "Connecting…" : "Connect"}</button></div>
          <p className="rust-small">Kept in this page’s memory only. Never placed in a URL or browser storage.</p>
        </form>}
        {connectionError && <p role="alert" className="rust-error">{connectionError}</p>}
      </div>
    </section>
    <section className="rust-context-controls" aria-label="Choose a context">
      <form onSubmit={inspect}><label htmlFor="rust-context-id">Retained context ID</label>
        <div className="rust-control-row"><input id="rust-context-id" value={contextId} disabled={!info} autoComplete="off"
          onChange={event => { coordinator.current.cancel(); setContextId(event.target.value); setReadState({phase: "idle"}); }}/>
          <button type="submit" disabled={!info || !validId(contextId)}>{readState.phase === "loading" ? "Read again" : "Read context"}</button>
        </div>
      </form>
      <p className="rust-small">Context discovery and private continuation browsing are not connected. Enter an ID from an existing retained preparation.</p>
    </section>
    <div className="rust-read-area">
      {readState.phase === "idle" && <p className="rust-empty">{info ? "Choose a retained context to inspect its sources and omissions." : "Connect to read a retained context."}</p>}
      {readState.phase === "loading" && <p role="status">Reading and checking retained context…</p>}
      {readState.phase === "error" && <p role="alert" className="rust-error">{readState.message}</p>}
      {readState.phase === "ready" && <ContextView key={readState.value.id} value={readState.value}/>}
    </div>
  </main>;
}
