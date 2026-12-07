import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import test from "node:test";
import {CommandLedger, prepareCommand, draftAfterCommand} from "./commands.ts";
import {PendingCommandStore} from "./pendingCommand.ts";
import {DurableCommands, type Exclusive} from "./durableCommands.ts";
import {ADMISSION_SCHEMA, ADMISSION_RECEIPT, admissionAvailability, admissionCandidate,
  admissionRequestHash, validAdmissionReceipt} from "./ownerAdmission.ts";
import {advertisedContinuityFixture} from "../tests/continuity158.fixture.ts";
import {advertisedOwnerContinuity} from "./advertisedContinuity.ts";
import {conversationProjection} from "./oneseshProjection.ts";

const coordinator = "c".repeat(64), head = "a".repeat(64), owner = "owner";
const source = {branch_id: "branch-a", ordinal: 2, text_sha256: "d".repeat(64)};
function setup() {
  const data = new Map<string, string>();
  const storage = {getItem:(k:string)=>data.get(k)??null, setItem:(k:string,v:string)=>{data.set(k,v);},
    removeItem:(k:string)=>{data.delete(k);}};
  let tail: Promise<unknown> = Promise.resolve();
  const exclusive: Exclusive = (_key, action) => {const next=tail.then(action);tail=next.catch(()=>undefined);return next;};
  const ledger = new CommandLedger(); ledger.prepare("lab_enqueue", {item_id:"inbox-a",message_id:"stored-a"}, head);
  if (ledger.state.phase !== "review") throw Error("fixture");
  const command = ledger.state.command, store = new PendingCommandStore(storage,coordinator);
  const flow = new DurableCommands(ledger,store,exclusive); flow.humanSessionId=owner;flow.admissionSource=source;
  return {data,storage,exclusive,ledger,command,store,flow};
}
async function receipt(command: ReturnType<typeof prepareCommand>, status="completed") {
  return {schema:ADMISSION_RECEIPT,coordinator_id:coordinator,human_session_id:owner,command_id:command.command_id,
    command_type:"lab_enqueue",request_hash:await admissionRequestHash(command,owner),
    request_hash_scope:"configured-owner-type-payload",journal_namespace:"onesesh.command_service.command.v1:",
    item_id:command.payload.item_id,message_id:command.payload.message_id,source,
    status,result:status==="completed"?{item_id:command.payload.item_id,status:"pending",duplicate:false,head:"b".repeat(64)}:null,
    observed_head:"e".repeat(64),read_only:true,resend_authorized:false};
}

test("explicit discovery, verified owner joins, no focus routing or read-capability inference", () => {
  const raw=advertisedContinuityFixture();
  const continuity=advertisedOwnerContinuity(raw,conversationProjection(raw));
  assert.equal(continuity.phase,"ready");
  assert.equal(admissionAvailability(raw,continuity),"unavailable");
  const qualified={...raw,supported_owner_admission:{schema:ADMISSION_SCHEMA,command:"lab_enqueue",receipt_schema:ADMISSION_RECEIPT,
    human_session_id:raw.configured_human_session_id,coordinator_id:raw.coordinator_id,dispatch_authorized:false}};
  assert.equal(admissionAvailability(qualified,continuity),"available");
  for (const patch of [{human_session_id:"foreign"},{coordinator_id:"b".repeat(64)},{dispatch_authorized:true},{extra:"unsafe"}])
    assert.equal(admissionAvailability({...qualified,supported_owner_admission:{...qualified.supported_owner_admission,...patch}},continuity),"conflicting");
  if(continuity.phase!=="ready")return;
  const candidate=continuity.value.inputs.find(admissionCandidate)!;
  assert.ok(candidate);assert.equal(raw.human_session.focus_branch_id,"branch-b");
  assert.equal(admissionCandidate({...candidate,branch_id:"branch-a"}),true); // Focus is not an admission input.
  assert.equal(admissionCandidate({...candidate,branch_id:null}),false);
  assert.equal(admissionCandidate({...candidate,admission:{item_id:"already",status:"pending"}}),false);
  assert.equal(admissionAvailability({...qualified,head:"f".repeat(64)},continuity),"conflicting");
});
test("closed grammar, exact original hash scope and receipt provenance", async () => {
  const {command}=setup();
  assert.throws(()=>prepareCommand("lab_enqueue",{item_id:"i",message_id:"m",session_id:"foreign"},head));
  assert.throws(()=>prepareCommand("lab_enqueue",{item_id:"../bad",message_id:"m"},head));
  const expected=createHash("sha256").update(JSON.stringify({payload:{item_id:"inbox-a",message_id:"stored-a"},session_id:owner,type:"lab_enqueue"})).digest("hex");
  assert.equal(await admissionRequestHash(command,owner),expected);
  const value=await receipt(command);
  assert.equal(await validAdmissionReceipt(value,command,coordinator,owner,source),true);
  for(const patch of [{coordinator_id:"f".repeat(64)},{human_session_id:"foreign"},{command_id:"other"},{request_hash:"f".repeat(64)},
    {request_hash_scope:"full-envelope"},{journal_namespace:"sql"},{item_id:"other"},{message_id:"other"},{read_only:false},
    {resend_authorized:true},{status:"committed"},{status:["completed"]},{committed_head:head},{source:{...source,branch_id:"branch-b"}},
    {source:{...source,text_sha256:"f".repeat(64)}},{result:{...value.result!,item_id:"other"}},
    {result:{...value.result!,status:["pending"]}}])
    assert.equal(await validAdmissionReceipt({...value,...patch},command,coordinator,owner,source),false,JSON.stringify(patch));
});
test("persist exact v2 owner/source before send, distinct admitted result, v1 SQL cannot clear", async () => {
  const {flow,command,store}=setup();const real=globalThis.fetch;const value=await receipt(command);const paths:string[]=[];
  globalThis.fetch=async(path)=>{
    paths.push(String(path)); const saved=store.read();assert.equal(saved?.schema_version,2);assert.equal(saved?.human_session_id,owner);
    assert.deepEqual(saved?.admission_source,source);return Response.json(value);
  };
  try {
    const state=await flow.send("synthetic-token",head);
    assert.equal(state.phase,"admitted");assert.equal(store.read(),null);
    assert.deepEqual(paths,["/api/commands","/api/command-receipts"]);
    assert.equal(draftAfterCommand("unrelated draft",state),"unrelated draft");
    store.stage(command,owner,source);
    assert.throws(()=>store.clearCommitted(command.command_id,{coordinator_id:coordinator,command_id:command.command_id,status:"committed",
      read_only:true,resend_authorized:false,committed_head:head,request_hash:"d".repeat(64)}));
    assert.ok(store.read());
  } finally {globalThis.fetch=real;}
});
test("lost outer return, reload and another tab never resend; receipt only settles completion", async () => {
  const {flow,ledger,command,store,exclusive}=setup();const real=globalThis.fetch;const value=await receipt(command);let sends=0,reads=0;
  globalThis.fetch=async(path)=>{if(path==="/api/commands"){sends++;throw Error("lost");}reads++;return Response.json(value);};
  try {
    assert.equal((await flow.send("synthetic",head)).phase,"uncertain");
    const reload=new DurableCommands(new CommandLedger(),store,exclusive);reload.humanSessionId=owner;
    reload.restore();assert.equal((await reload.send("synthetic",head)).phase,"uncertain");
    assert.equal((await reload.reconcile("synthetic")).phase,"admitted");
    assert.equal(store.read(),null); // Other tab removal alone does not resolve original tab.
    assert.equal(ledger.state.phase,"uncertain");
    assert.equal((await flow.reconcile("synthetic")).phase,"admitted");
    assert.equal(sends,1);assert.equal(reads,2);
  } finally {globalThis.fetch=real;}
});
test("absent and consumed-unresolved receipt keep obligation even with inbox visible", async () => {
  const {flow,command,store}=setup();const real=globalThis.fetch;store.stage(command,owner,source);
  try {
    for(const status of ["not_observed","consumed_unresolved"]){
      const value=await receipt(command,status);globalThis.fetch=async(path)=>{assert.equal(path,"/api/command-receipts");return Response.json(value);};
      const state=await flow.reconcile("synthetic");assert.equal(state.phase,"uncertain");assert.ok(store.read());
      if(state.phase==="uncertain")assert.match(state.message,new RegExp(status));
    }
  } finally {globalThis.fetch=real;}
});
test("cross-tab owner change and new generic command cannot bypass retained admission", async () => {
  const {flow,store,exclusive}=setup();const real=globalThis.fetch;let sends=0;
  const otherLedger=new CommandLedger();otherLedger.prepare("create_question",{text:"other"},head);
  const other=new DurableCommands(otherLedger,store,exclusive);other.humanSessionId=owner;
  globalThis.fetch=async()=>{sends++;throw Error("unknown");};
  try {
    await Promise.all([flow.send("synthetic",head),other.send("synthetic",head)]);
    assert.equal(sends,1);assert.equal(otherLedger.state.phase,"uncertain");
    other.humanSessionId="foreign";assert.throws(()=>other.restore(),/original owner/);
    await assert.rejects(other.reconcile("synthetic"),/original owner/);assert.equal(sends,1);
  } finally {globalThis.fetch=real;}
});
test("bad receipt never clears; storage/owner/source failures prevent first fetch", async () => {
  const {flow,command,store,storage,ledger,exclusive}=setup();const real=globalThis.fetch;let sends=0;
  globalThis.fetch=async()=>{sends++;return Response.json({...await receipt(command),request_hash:"f".repeat(64)});};
  try {
    flow.admissionSource=undefined;await assert.rejects(flow.send("synthetic",head));assert.equal(sends,0);
    flow.admissionSource=source;await assert.rejects(flow.send("synthetic",head));assert.ok(store.read());
    const saved=JSON.parse(storage.getItem(store.key)!);saved.schema_version=1;storage.setItem(store.key,JSON.stringify(saved));
    assert.throws(()=>store.read());
    const broken=new PendingCommandStore({...storage,getItem:()=>null,setItem:()=>{throw Error("quota");}},coordinator);
    ledger.state={phase:"review",command};const fresh=new DurableCommands(ledger,broken,exclusive);fresh.humanSessionId=owner;fresh.admissionSource=source;
    const before=sends;await assert.rejects(fresh.send("synthetic",head),/quota/);assert.equal(sends,before);
  } finally {globalThis.fetch=real;}
});
