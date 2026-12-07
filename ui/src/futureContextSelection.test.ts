// Prospective1286 wire fixtures, not a live backend or genuine grant fixture.
import test from "node:test";
import assert from "node:assert/strict";
import { parseRequestContext, requestContextSupported, type CurrentRequestContext } from "./requestContext.ts";
import { SELECTION_CAPABILITY, SELECTION_RECEIPT, parseFutureSelection, selectionAdvertised,
  selectionPayload, selectionRequestHash, validSelectionReceipt } from "./futureContextSelection.ts";
import { CommandLedger, prepareCommand } from "./commands.ts";
import { DurableCommands } from "./durableCommands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";

export const H = "a".repeat(64), E = "b".repeat(64), C = "c".repeat(64);
export const expected = {owner:"owner", head:H, request:{execution_id:"run",attempt_id:"attempt",request_sha256:E,investigator_id:"discussion"}};
export function future() {
  return {schema:"future-context-selection/1",human_session_id:"owner",session_id:"discussion",head:H,
    session_version:4,selection_revision:0,effective:null,pending:null,
    boundary:{compatible:true,obligations:[],conversation:{outcome:"ready",pending_provider:false,pending_tools:false}},
    read_only:true,automatic_application:false,application_authorized:false,application_revalidates_original_guards:true,
    capability:structuredClone(SELECTION_CAPABILITY),private_protocol_visible:false};
}
export function fixture() {
  return {schema:"request-context/2",human_session_id:"owner",execution_id:"run",attempt_id:"attempt",request_sha256:E,
    request_session_version:1,head:H,read_only:true,dispatch_authorized:false,retry_authorized:false,selection_supported:false,
    selection_not_supported_reason:"initial_request_selection_not_supported",selection_coverage:"owned_discussion_followup_evidence_only",
    availability:"available",reason:null,prepared_at_head:C,manifest_sha256:E,request_bytes:1000,
    delivery:{state:"request_acknowledged",outcome_id:"outcome"},
    coverage:{candidate_universe:"immutable_scope_and_owned_result_grants",visible_occurrences:"typed_human_inputs_evidence_tool_results_and_optional_evidence",
      private_protocol:"not_exposed",complete_prompt_visible:false},
    items:[{id:`context_${E}`,kind:"evidence",label:"Permitted evidence",source_ref:{sha256:E},source_sha256:E,source_bytes:80,
      available:true,selected:true,omission_reason:null,occurrences:[{message_index:0,content_path:["content_json","evidence",0],json_value_bytes:90}],
      selectable:false,selection:{pinned:false,excluded_from_optional_supplement:false,locked_history_occurrence:true,prior_exposure_revoked:false}}],
    effective_selection:null,future_selection:future()};
}
function current(raw: unknown = fixture()) { return parseRequestContext(raw,expected) as CurrentRequestContext; }
function snapshot() {
  return {supported_request_context:{schema:"request-context/2",query:"/api/request-context/{execution_id}",
    selection_supported:true,selection_coverage:"owned_discussion_followup_evidence_only",source_body_accessor:false},
    supported_future_context_selection:{...SELECTION_CAPABILITY,receipt_schema:SELECTION_RECEIPT}};
}
const draft = () => prepareCommand("human_context_selection", {destination_id:"discussion",expected_session_version:4,
  expected_selection_revision:0,pins:[E],excludes:[]},H,"choice-1");
async function receipt(command = draft(), changes: Record<string, unknown> = {}) {
  return {schema:SELECTION_RECEIPT,coordinator_id:C,command_id:command.command_id,
    request_sha256:await selectionRequestHash(command),human_session_id:"owner",read_only:true,
    resend_authorized:false,dispatch_authorized:false,observed_head:E,status:"committed",committed_head:E,
    selection:{revision:1,status:"applied",selection_sha256:E,applied_session_version:5},...changes};
}
function store() {
  const values = new Map<string,string>();
  const storage = {getItem:(key:string)=>values.get(key)??null,setItem:(key:string,v:string)=>{values.set(key,v);},
    removeItem:(key:string)=>{values.delete(key);}};
  return new PendingCommandStore(storage,C);
}
function durable(saved = store()) {
  const ledger = new CommandLedger(), flow = new DurableCommands(ledger,saved,async(_,action)=>action());
  flow.humanSessionId="owner";
  return {ledger,flow,saved};
}

test("historical unsupported initial request and current future selection are independent",()=>{
  const raw=fixture(), value=current(raw);
  assert.equal(value.selection_supported,false);
  assert.equal(value.future_selection?.session_version,4);
  assert.equal(value.items[0].selection?.locked_history_occurrence,true);
  raw.future_selection.session_version=5;
  assert.equal(value.future_selection?.session_version,4);
  assert.equal(current({...fixture(),future_selection:null}).future_selection,null,"no inferred current state");
});
test("exact capabilities preserve legacy and require coordinator-bound successor before selection",()=>{
  assert.equal(requestContextSupported(snapshot()),true); assert.equal(selectionAdvertised(snapshot()),true);
  for (const change of [{receipt_schema:"future-context-selection-receipt/1"},{receipt_schema:undefined},{protocol_pruning:true},{extra:true}])
    assert.equal(selectionAdvertised({...snapshot(),supported_future_context_selection:{...snapshot().supported_future_context_selection,...change}}),false);
  assert.equal(requestContextSupported({supported_request_context:{...snapshot().supported_request_context,source_body_accessor:true}}),false);
});
test("closed v3 owner, actor, attempt, head and private-field negatives",()=>{
  for (const [key,value] of Object.entries({human_session_id:"other",execution_id:"other",attempt_id:"other",head:C,request_sha256:C,
    selection_supported:true,selection_coverage:"all",private_body:"SECRET"})) assert.throws(()=>current({...fixture(),[key]:value}),key);
  for (const change of [{session_id:"foreign"},{human_session_id:"foreign"},{head:C},{read_only:1},{application_authorized:true},
    {automatic_application:true},{private_protocol_visible:true},{session_version:0}]) {
    assert.throws(()=>current({...fixture(),future_selection:{...future(),...change}}),JSON.stringify(change));
  }
  assert.throws(()=>parseRequestContext(fixture(),{...expected,request:{...expected.request,investigator_id:undefined}}));
  assert.throws(()=>parseRequestContext(fixture(),{...expected,schema:"request-context/1"}));
  assert.throws(()=>current({...fixture(),selection_not_supported_reason:"destination_not_supported"}));
  const raw=fixture(); Object.assign(raw.items[0].source_ref,{body:"SECRET"});
  assert.throws(()=>current(raw));
});
test("typed original source references cannot be reassigned to a different actor",()=>{
  const raw=fixture();
  Object.assign(raw.items[0],{kind:"tool_result",label:"Owned tool result",source_ref:{session_id:"foreign",batch_version:2,call_ref_sha256:E}});
  delete (raw.items[0] as Record<string,unknown>).selection;
  assert.throws(()=>current(raw));
});
test("effective selection requires complete typed disjoint identity and locked history truth",()=>{
  const effective={schema:"future-context-selection/1",revision:1,selection_sha256:C,applied_session_version:3,
    pins:[E],excludes:[],supplemental_ids:[],locked_present:[E],prior_exposure_revoked:false,protocol_locked:true};
  const raw={...fixture(),request_session_version:3,effective_selection:effective,selection_supported:true,
    selection_not_supported_reason:null,future_selection:null};
  raw.items[0].selection.pinned=true;
  assert.equal(current(raw).effective_selection?.revision,1);
  for (const change of [{prior_exposure_revoked:true},{protocol_locked:false},{pins:[E,E]},{excludes:[E]},
    {supplemental_ids:[C]},{applied_session_version:4},{private_source:"SECRET"}])
    assert.throws(()=>current({...raw,effective_selection:{...effective,...change}}));
  assert.throws(()=>current({...raw,future_selection:future()}),"current state cannot forget an applied historical choice");
  assert.throws(()=>current({...raw,items:[{...raw.items[0],selection:{...raw.items[0].selection,locked_history_occurrence:false}}]}));
});
test("pending choice stays unapplied and cannot be applied at a held boundary",()=>{
  const pending={revision:1,pins:[E],excludes:[],status:"pending_boundary",applied_version:null,pending_selection_revision:null};
  const raw={...future(),selection_revision:1,pending,boundary:{compatible:false,
    obligations:[{execution_id:"run",attempt_id:"attempt",request_session_version:3,request_sha256:E,
      execution_status:"uncertain",attempt_status:"uncertain",needs_reconciliation:true,bound:true}],
    conversation:{outcome:"ready",pending_provider:true,pending_tools:false}}};
  const value=parseFutureSelection(raw,"owner","discussion",H,1);
  assert.deepEqual(selectionPayload(value,{pins:[E],excludes:[]}),{destination_id:"discussion",expected_session_version:4,
    expected_selection_revision:1,pins:[E],excludes:[]});
  assert.throws(()=>selectionPayload(value));
  assert.throws(()=>parseFutureSelection({...raw,boundary:{...raw.boundary,compatible:true}},"owner","discussion",H,1));
  const ready=parseFutureSelection({...raw,boundary:future().boundary},"owner","discussion",H,1);
  assert.equal(selectionPayload(ready).pending_selection_revision,1);
});
test("closed payloads reject non-evidence intent, duplicates, overlaps, unsorted or excess arrays",()=>{
  for (const change of [{pins:[E,E]},{pins:[C,E]},{pins:[E],excludes:[E]},{owner:"other"},
    {expected_session_version:true},{expected_selection_revision:256},{pins:Array(129).fill(E)},{pins:["../private"]}])
    assert.throws(()=>prepareCommand("human_context_selection",{...draft().payload,...change},H));
  assert.throws(()=>prepareCommand("human_context_selection_apply",{destination_id:"discussion",expected_session_version:4,
    expected_selection_revision:2,pending_selection_revision:1},H));
  assert.throws(()=>prepareCommand("human_message",{text:"old contract unchanged",message_id:"x"},H));
});
test("selection receipt binds full envelope, configured owner and coordinator; never legacy normalization",async()=>{
  const command=draft(), good=await receipt(command);
  // Independently computed with Python json.dumps(sort_keys=True,
  // separators=(",",":"),ensure_ascii=False,allow_nan=False), then SHA-256.
  assert.equal(await selectionRequestHash(command),"a7c8c9d23def819b353ba5e3db72d030997a2782d7e131a9845ec8c5cc0fbdcc");
  assert.equal(await validSelectionReceipt(good,command,"owner",C),true);
  for (const change of [{schema:"future-context-selection-receipt/1"},{coordinator_id:H},{coordinator_id:undefined},
    {human_session_id:"foreign"},{command_id:"foreign"},{request_sha256:H},{request_hash:E},{resend_authorized:true},
    {dispatch_authorized:true},{status:"completed"},{committed_head:undefined},{selection:{...good.selection,revision:2}}])
    assert.equal(await validSelectionReceipt({...good,...change},command,"owner",C),false,JSON.stringify(change));
  const other=prepareCommand(command.type,{...command.payload,pins:[]},H,command.command_id);
  assert.equal(await validSelectionReceipt(good,other,"owner",C),false);
  const absent={...good,status:"not_observed",selection:null} as Record<string,unknown>; delete absent.committed_head;
  assert.equal(await validSelectionReceipt(absent,command,"owner",C),true);
  assert.equal(await validSelectionReceipt({...absent,committed_head:E},command,"owner",C),false);
});
test("existing durable journal sends once, checks exact typed receipt, and preserves storage identity",async()=>{
  const {ledger,flow,saved}=durable(), original=globalThis.fetch, calls:string[]=[];
  ledger.prepare("human_context_selection",draft().payload,H);
  const command=ledger.state.phase==="review"?ledger.state.command:draft(), good=await receipt(command);
  globalThis.fetch=async(url,init)=>{calls.push(String(url));
    assert.deepEqual(JSON.parse(String(init?.body)),command);
    assert.equal(saved.read()?.command.command_id,command.command_id,"persisted before first transport");
    return new Response(JSON.stringify(good));};
  try {
    assert.equal((await flow.send("SYNTHETIC",H)).phase,"committed");
    assert.deepEqual(calls,["/api/commands","/api/command-receipts"]);
    assert.equal(saved.read(),null);
    assert.match(saved.key,/research-lab.pending-command.v1:/);
    await assert.rejects(flow.send("SYNTHETIC",H));
    assert.equal(calls.length,2);
  } finally {globalThis.fetch=original;}
});
test("lost return and reload never resend; not-observed or mismatched receipt does not clear journal",async()=>{
  const {ledger,flow,saved}=durable(), original=globalThis.fetch, calls:string[]=[];
  ledger.prepare("human_context_selection",draft().payload,H);
  globalThis.fetch=async(url)=>{calls.push(String(url));throw new TypeError("lost");};
  try {
    assert.equal((await flow.send("SYNTHETIC",H)).phase,"uncertain");
    const restored=durable(saved);
    assert.equal(restored.flow.restore().phase,"uncertain");
    assert.equal(calls.length,1,"restore does not fetch");
    const cmd=saved.read()!.command;
    const absent=await receipt(cmd,{status:"not_observed",selection:null}) as Record<string,unknown>; delete absent.committed_head;
    globalThis.fetch=async(url)=>{calls.push(String(url));return new Response(JSON.stringify(absent));};
    assert.equal((await restored.flow.reconcile("SYNTHETIC")).phase,"uncertain"); assert.ok(saved.read());
    globalThis.fetch=async()=>new Response(JSON.stringify(await receipt(cmd,{coordinator_id:H})));
    await assert.rejects(restored.flow.reconcile("SYNTHETIC")); assert.ok(saved.read());
    globalThis.fetch=async(url)=>{calls.push(String(url));return new Response(JSON.stringify(await receipt(cmd)));};
    assert.equal((await restored.flow.reconcile("SYNTHETIC")).phase,"committed"); assert.equal(saved.read(),null);
    assert.equal(calls.filter(x=>x==="/api/commands").length,1);
  } finally {globalThis.fetch=original;}
});
test("ordinary generic clear cannot delete a selection journal and another owner cannot restore it",async()=>{
  const saved=store(), command=draft(); saved.stage(command,"owner");
  assert.throws(()=>saved.clearCommitted(command.command_id,{...awaitableReceipt(),request_hash:E}));
  const restored=durable(saved); restored.flow.humanSessionId="foreign";
  assert.throws(()=>restored.flow.restore()); assert.ok(saved.read());
  function awaitableReceipt() {return {command_id:command.command_id,coordinator_id:C,status:"committed",
    committed_head:E,read_only:true,resend_authorized:false};}
});
test("explicit selection conflict is visible but never clears or authorizes replacement",async()=>{
  const {ledger,flow,saved}=durable(), original=globalThis.fetch;
  ledger.prepare("human_context_selection",draft().payload,H);
  let calls=0;
  globalThis.fetch=async()=>{calls++;return new Response("PRIVATE INTERNAL ERROR",{status:409});};
  try {
    const result=await flow.send("SYNTHETIC",H);
    assert.equal(result.phase,"uncertain");
    if(result.phase==="uncertain") {
      assert.match(result.message,/state or prerequisites changed/);
      assert.match(result.message,/receipt check or operator reconciliation/);
      assert.doesNotMatch(result.message,/PRIVATE INTERNAL/);
    }
    assert.ok(saved.read()); assert.throws(()=>ledger.prepare("human_context_selection",draft().payload,H));
    assert.equal(calls,1);
  } finally {globalThis.fetch=original;}
});
