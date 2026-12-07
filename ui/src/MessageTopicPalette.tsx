import {useEffect, useMemo, useState} from "react";
import {DirectorProposalPalette} from "./DirectorProposalPalette.tsx";
import {validTopicLabel, PAGE_SIZE, type ConversationMessage} from "./rustConversation.ts";
import {checkEarlierTopic, topicSwatch, type MessageTopic} from "./messageTopic.ts";
import type {RustConversationClient} from "./rustConversationApi.ts";

interface Props {
  generation: string; client: RustConversationClient; supported: boolean; messages: ConversationMessage[];
  blocked: boolean; revision: number; onSave: (topic: MessageTopic, label: string | null) => void;
  directorSupported:boolean; investigation?:string;
}
type Entry = {message: ConversationMessage; topic: MessageTopic | null};
function caption(m: ConversationMessage) {
  const excerpt = Array.from(m.content.trim().replace(/\s+/gu, " "));
  return `Session v${m.insertionVersion} · ${excerpt.slice(0,54).join("")}${excerpt.length > 54 ? "…" : ""}`;
}
function TopicEditor({topic,client,generation,blocked,onSave}: Pick<Props,"client"|"generation"|"blocked"|"onSave"> & {topic:MessageTopic}) {
  const [label,setLabel] = useState(topic.label ?? ""), [earlier,setEarlier] = useState<MessageTopic[]>([]);
  const [historyState,setHistoryState] = useState<"idle"|"read"|"error">("idle");
  const last = earlier.at(-1) ?? topic;
  useEffect(() => {
    if (historyState !== "read" || !last.previous) return;
    const request = new AbortController();
    void client.readMessageTopic(generation,topic.message,request.signal,last.previous).then(previous => {
      checkEarlierTopic(last,previous);
      if (!request.signal.aborted) { setEarlier(rows => [...rows,previous]); setHistoryState("idle"); }
    }).catch(() => { if (!request.signal.aborted) setHistoryState("error"); });
    return () => request.abort();
  },[client,generation,topic,last,historyState]);
  return <div className="rc-topic-editor">
    <details><summary>Read source message</summary>
      <p className="rc-message-body">{topic.message.content}</p>
      <p className="rc-muted">Message {topic.message.id} · recorded at event {topic.sourceOrigin.sequence}</p>
      <p className="rc-muted">SHA-256 <code>{topic.sourceHash}</code></p>
      <p className="rc-muted">Recording command <code>{topic.sourceOrigin.command_id}</code></p>
    </details>
    <p>{topic.status === "not_supplied" ? "No owner topic recorded for this message." :
      topic.status === "dismissed" ? `Owner account dismissed this topic at event ${topic.origin!.sequence}.` :
        `Owner account label · version ${topic.version} · event ${topic.origin!.sequence}`}</p>
    <form onSubmit={event => { event.preventDefault(); if (!blocked && validTopicLabel(label) && label !== topic.label) onSave(topic,label); }}>
      <label htmlFor="rc-topic-label">Topic label</label>
      <input id="rc-topic-label" value={label} disabled={blocked} onChange={e => setLabel(e.target.value)} />
      {label && !validTopicLabel(label) && <p>Use up to 160 UTF-8 bytes of plain text, without surrounding spaces.</p>}
      <div className="rc-controls"><button type="submit" disabled={blocked || !validTopicLabel(label) || label === topic.label}>Save topic label</button>
        {topic.status === "active" && <button type="button" disabled={blocked} onClick={() => onSave(topic,null)}>Dismiss topic label</button>}</div>
    </form>
    {topic.origin && <details><summary>Topic receipt</summary><p>Command <code>{topic.origin.command_id}</code></p>
      <p>Request SHA-256 <code>{topic.origin.request_hash}</code></p><p>Event {topic.origin.sequence} · <code>{topic.origin.head}</code></p></details>}
    {earlier.length > 0 && <ol aria-label="Earlier topic versions">{earlier.map(v => <li key={v.version}>Version {v.version} · {
      v.status === "dismissed" ? "Dismissed" : v.label} · Owner account · event {v.origin!.sequence}</li>)}</ol>}
    {last.previous && <button type="button" disabled={historyState==="read"} onClick={() => setHistoryState("read")}>Read previous topic version</button>}
    {historyState === "error" && <p role="status">The earlier topic version could not be verified.</p>}
  </div>;
}
export function MessageTopicPalette({generation,client,supported,messages,blocked,revision,onSave,directorSupported,investigation}: Props) {
  const [open,setOpen] = useState(false), [page,setPage] = useState(0), [refresh,setRefresh] = useState(0);
  const [selection,setSelection] = useState(""), [loaded,setLoaded] = useState<{key:string; entries:Entry[]} | null>(null);
  const pages = Math.max(1,Math.ceil(messages.length/PAGE_SIZE)), currentPage = Math.min(page,pages-1);
  const start = currentPage * PAGE_SIZE, group = useMemo(()=>messages.slice(start,start + PAGE_SIZE),[messages,start]);
  const key = JSON.stringify([generation,investigation,group.map(m => m.id),revision,refresh]);
  useEffect(() => {
    if (!open || !supported || !messages.length) return;
    const request = new AbortController(), entries: Entry[] = [];
    async function load() {
      const selected = messages.slice(start,start+PAGE_SIZE);
      for (let i=0; i<selected.length && !request.signal.aborted; i+=4) {
        entries.push(...await Promise.all(selected.slice(i,i+4).map(async message => {
          try { return {message,topic:await client.readMessageTopic(generation,message,request.signal)}; }
          catch { return {message,topic:null}; }
        })));
      }
      if (!request.signal.aborted) setLoaded({key,entries});
    }
    void load();
    return () => request.abort();
  },[client,generation,open,supported,messages,start,key]);
  const entries = loaded?.key === key ? loaded.entries : null, selected = entries?.find(e => e.message.id === selection);
  const active = (entries ?? []).flatMap(({message,topic}) => topic?.status === "active" && topic.label !== null ? [{message,label:topic.label}] : []);
  const unavailable = entries?.filter(e => !e.topic).length ?? 0;
  return <details className="rc-topic-palette" onToggle={e => { setOpen(e.currentTarget.open); if (!e.currentTarget.open) setLoaded(null); }}>
    <summary>Conversational palette</summary>
    {open && (!supported && !directorSupported ? <p>This service does not supply message topics.</p> : !messages.length ? <p>No messages in this view.</p> : <>
      {supported && <p className="rc-muted">Owner account labels for the messages shown.</p>}
      {pages > 1 && <div className="rc-controls">
        <button type="button" disabled={!currentPage} onClick={() => setPage(currentPage-1)}>Previous palette page</button>
        <span>Messages {start+1}–{start+group.length} of {messages.length} shown</span>
        <button type="button" disabled={currentPage+1>=pages} onClick={() => setPage(currentPage+1)}>Next palette page</button>
      </div>}
      {!supported ? <p>This service does not supply owner account labels.</p> : entries ? <>
        {active.length > 0 && <ul aria-label="Active topic labels" className="rc-topic-swatches">{active.map(({message,label}) =>
          <li key={message.id}><button type="button" data-color={topicSwatch(label)} aria-pressed={message.id===selection}
            onClick={() => setSelection(message.id)}>{label} <small>· Session v{message.insertionVersion}</small></button></li>)}</ul>}
        {!active.length && !unavailable && <p>No active owner labels on these messages.</p>}
        {unavailable > 0 && <p role="status">Topic evidence unavailable for {unavailable} of {entries.length} messages.</p>}
        <label htmlFor="rc-topic-source">Source message</label>
        <select id="rc-topic-source" value={selected?.message.id ?? ""} onChange={e => setSelection(e.target.value)}>
          <option value="">Choose a message</option>{entries.map(({message}) => <option key={message.id} value={message.id}>{caption(message)}</option>)}
        </select>
        {selected && (selected.topic ? <TopicEditor key={selected.message.id+":"+selected.topic.version} topic={selected.topic}
          client={client} generation={generation} blocked={blocked} onSave={onSave}/> : <p>This message’s topic could not be verified.</p>)}
      </> : <p role="status">Reading message topics…</p>}
      {directorSupported ? <DirectorProposalPalette key={key} client={client} generation={generation} messages={group}
        investigation={investigation} selection={selection} select={setSelection}/> : <p>This service does not supply verified director proposals.</p>}
      <button type="button" onClick={() => setRefresh(i => i+1)}>Refresh palette</button>
    </>)}
  </details>;
}
