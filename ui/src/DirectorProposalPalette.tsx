import {useEffect,useState} from "react";
import {topicSwatch} from "./messageTopic.ts";
import type {DirectorProposal} from "./directorProposal.ts";
import type {ConversationMessage} from "./rustConversation.ts";
import type {RustConversationClient} from "./rustConversationApi.ts";

type Read = {message:ConversationMessage; proposal:DirectorProposal|null; failed:boolean};
interface Props {messages:ConversationMessage[]; client:RustConversationClient; generation:string; investigation?:string;
  selection:string; select:(id:string)=>void}
export function DirectorProposalPalette({messages,client,generation,investigation,selection,select}:Props) {
  const [reads,setReads]=useState<Read[]>([]), [evidenceFor,setEvidenceFor]=useState(""), [revision,setRevision]=useState(0);
  useEffect(() => {
    const request=new AbortController();
    async function read() {
      for(const message of messages) {
        let observation:Read;
        try { observation={message,proposal:await client.latestDirectorProposal(generation,message,request.signal,investigation),failed:false}; }
        catch { observation={message,proposal:null,failed:true}; }
        if(request.signal.aborted) return;
        setReads(rows=>[...rows,observation]);
      }
    }
    setReads([]); void read();
    return ()=>request.abort();
  },[client,generation,messages,investigation,revision]);
  const failed=reads.filter(r=>r.failed).length, selected=reads.find(r=>r.message.id===selection);
  const proposals=reads.flatMap(({message,proposal})=>proposal?[{message,proposal}]:[]);
  function inspect() {
    setReads([]); setEvidenceFor(selection); setRevision(n=>n+1);
  }
  return <section aria-label="Director proposals">
    <h3>Director proposals</h3>
    {proposals.length>0 && <ul className="rc-topic-swatches" aria-label="Proposed topic labels">{proposals.map(({message,proposal})=>
      <li key={message.id}><button type="button" data-color={topicSwatch(proposal.label)} aria-pressed={selection===message.id}
        onClick={()=>{setEvidenceFor(""); select(message.id);}}>{proposal.label} <small>· Session v{message.insertionVersion}</small></button></li>)}</ul>}
    {reads.length<messages.length ? <p role="status">Checking director proposals…</p> :
      !failed && !proposals.length && <p>No verified director proposal available for these messages.</p>}
    {failed>0 && <p role="status">The director lookup failed for {failed} {failed===1?"message":"messages"}. Refresh the palette to check again.</p>}
    {selected?.proposal && <><p>Proposal for {selected.proposal.investigation} · {selected.proposal.label}</p>
      {evidenceFor!==selection && <button type="button" onClick={inspect}>Read director proposal evidence</button>}
      {evidenceFor===selection && <dl aria-label="Director proposal evidence" className="rc-director-evidence">
        <dt>Source message</dt><dd>{selected.message.id} · {selected.proposal.sourceHash}</dd>
        <dt>Context</dt><dd>{selected.proposal.context} · {selected.proposal.manifest}</dd>
        <dt>Response</dt><dd>{selected.proposal.visibleBytes} UTF-8 bytes · {selected.proposal.visibleHash}</dd>
        <dt>Investigator</dt><dd>{selected.proposal.investigator} · {selected.proposal.model}</dd>
        <dt>Collection</dt><dd>{selected.proposal.collection} · {selected.proposal.attempt}</dd>
        <dt>Resolved call</dt><dd>{selected.proposal.call} · {selected.proposal.result}</dd>
        <dt>Issuer live qualification</dt><dd>{selected.proposal.issuerQualified?"Qualified by issuer":"Unqualified by issuer"}</dd>
      </dl>}
    </>}
    {selected && !selected.proposal && !selected.failed && proposals.length>0 && <p>No verified director proposal available for the selected message.</p>}
  </section>;
}
