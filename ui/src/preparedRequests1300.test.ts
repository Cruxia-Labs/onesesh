import assert from "node:assert/strict";
import test from "node:test";
import {textDigest, visibleRepliesProjection, validateCompleteReply} from "./visibleReplies.ts";
import {contextRequests} from "./contextRequests.ts";
import {advertisedOwnerContinuity} from "./advertisedContinuity.ts";
import {conversationProjection} from "./oneseshProjection.ts";
import {advertisedContinuityFixture} from "../tests/continuity158.fixture.ts";
import type {HumanSnapshot} from "./onesesh.ts";

const H=(x: string)=>x.repeat(64);
const session:HumanSnapshot={schema_version:1,read_only:true,session_id:"owner",head:H("a"),
  version:2,focus_branch_id:"branch",attention_events:[{ordinal:1,from_branch_id:null,to_branch_id:"branch",after_message_id:null}],
  messages:[{message_id:"initial",ordinal:2,branch_id:"branch",text:"Public synthetic question"}]};
const branches=[{branch_id:"branch",label:"Synthetic branch"}];
async function fixture():Promise<any> {
  const text_sha256=await textDigest(session.messages[0].text);
  const initial_source={session_id:"owner",message_id:"initial",branch_id:"branch",ordinal:2,text_sha256};
  const origin={kind:"finite_director",root_sha256:H("b"),batch_id:"discussion",
    submission_sha256:H("c"),claim_sha256:H("d"),initial_source};
  return {human_replies:{schema_version:4,human_session_id:"owner",head:session.head,read_only:true,
    excluded_nonassembly_observations:0,complete_delivery_asserted:false,scientific_agreement:"not_asserted",
    prepared_coverage:"owned_finite_director_only",
    human_message_events:[{message_id:"initial",ordinal:2,branch_id:"branch",event_seq:10,event_hash:H("1"),
      text_sha256,text_bytes:new TextEncoder().encode(session.messages[0].text).length}],
    replies:[{event_seq:30,event_hash:H("3"),human_session_id:"owner",investigator_id:"discussion",branch_id:"branch",
      purpose:"director",route:"synthetic",execution_id:"complete",attempt_id:"complete-attempt",outcome_id:"outcome",
      request_sha256:H("e"),response_artifact_sha256:H("f"),response_sha256:H("0"),
      observed_status:"completed",normalized_status:"completed",current_execution_status:"completed",needs_reconciliation:false,
      text:"Public response",text_sha256:await textDigest("Public response"),text_size_bytes:15,text_omission:null,origin}],
    pending:[{investigator_id:"discussion",branch_id:"branch",execution_id:"pending",attempt_id:"pending-attempt",
      request_sha256:H("e"),claim_event_seq:40,status:"running",needs_reconciliation:false,text_available:false,origin}],
    prepared:[{investigator_id:"discussion",branch_id:"branch",execution_id:"prepared",attempt_id:"prepared-attempt",
      request_sha256:H("e"),submission_event_seq:50,submission_event_hash:H("5"),status:"queued",attempt_status:"queued",
      needs_reconciliation:false,text_available:false,dispatch_asserted:false,
      origin:{kind:"finite_director_prepared",root_sha256:H("b"),batch_id:"discussion",submission_sha256:H("c"),initial_source}}],
  }};
}
const project=(raw:unknown)=>visibleRepliesProjection(raw,session,branches);

test("schema4 keeps real submission separate from claim/reply and orders exact context references",async()=>{
  const raw=await fixture(), before=JSON.stringify(raw), result=await project(raw);
  assert.equal(result.available,true);
  if(!result.available)return;
  assert.equal(result.prepared_coverage,"owned_finite_director_only");
  assert.equal(result.prepared?.[0].origin.kind,"finite_director_prepared");
  assert.equal("claim_sha256" in result.prepared![0].origin,false);
  assert.equal("claim_event_seq" in result.prepared![0],false);
  assert.equal(result.entries[1].kind==="reply" && result.entries[1].reply.origin?.kind,"finite_director");
  assert.equal(result.pending[0].origin?.kind,"finite_director");
  const requests=contextRequests(result);
  assert.deepEqual(requests.map(x=>[x.source,x.event_seq]),[["reply",30],["pending",40],["prepared",50]]);
  assert.equal(requests[2].submission_event_hash,H("5"));
  assert.equal("origin" in requests[2],false);
  assert.equal("outcome_id" in requests[2],false);
  assert.equal(JSON.stringify(raw),before);
});

test("schema4 retains strict schema2 claimed/completed origin and uncertainty semantics",async()=>{
  for(const collection of ["replies","pending"]) for(const origin of [undefined,{},{
    kind:"finite_director_prepared",root_sha256:H("b"),batch_id:"discussion",submission_sha256:H("c")}]) {
    const raw=await fixture();raw.human_replies[collection][0].origin=origin;
    assert.equal((await project(raw)).available,false);
  }
  const raw=await fixture(), reply=raw.human_replies.replies[0];
  Object.assign(reply,{normalized_status:"uncertain",needs_reconciliation:true,response_sha256:null,
    text:null,text_sha256:null,text_size_bytes:null,text_omission:"unverified_or_uncertain",complete_text_outcome_id:null});
  // An uncertain response may still be pending: preserve original overlap.
  Object.assign(raw.human_replies.pending[0],{execution_id:reply.execution_id,attempt_id:reply.attempt_id,status:"uncertain"});
  const result=await project(raw);
  assert.equal(result.available,true);
  if(result.available) assert.equal(result.entries[1].kind==="reply" && result.entries[1].reply.text,null);
});

for(const [label,patch] of Object.entries({
  claim:{claim_event_seq:45},outcome:{outcome_id:"fabricated"},ack:{acknowledged:true},
  dispatched:{dispatch_asserted:true},text:{text_available:true},reconcile:{needs_reconciliation:true},
  running:{status:"running"},attempt:{attempt_status:"running"},bool_number:{dispatch_asserted:0},
  fractional:{submission_event_seq:50.5},bad_hash:{submission_event_hash:"bad"},foreign:{branch_id:"foreign"},
  owner_collision:{submission_event_seq:10},reply_collision:{submission_event_seq:30},claim_collision:{submission_event_seq:40},
  event_hash_collision:{submission_event_hash:H("3")},execution_collision:{execution_id:"complete"},
  attempt_collision:{attempt_id:"pending-attempt"},private_body:{private_continuation:"PRIVATE_NOT_PROJECTED"},
})) test(`prepared ${label} is refused, never backfilled`,async()=>{
  const raw=await fixture();Object.assign(raw.human_replies.prepared[0],patch);
  assert.equal((await project(raw)).available,false);
});

test("prepared origin and original human-source joins are exact, earlier and complete",async()=>{
  for(const patch of [{claim_sha256:H("d")},{kind:"finite_director"},{submission_sha256:"bad"},
    {root_sha256:null},{batch_id:""}]) {
    const raw=await fixture();Object.assign(raw.human_replies.prepared[0].origin,patch);
    assert.equal((await project(raw)).available,false);
  }
  for(const patch of [{session_id:"foreign"},{message_id:"missing"},{branch_id:"foreign"},
    {ordinal:3},{text_sha256:H("a")},{extra:true}]) {
    const raw=await fixture();Object.assign(raw.human_replies.prepared[0].origin.initial_source,patch);
    assert.equal((await project(raw)).available,false);
  }
  const late=await fixture();late.human_replies.prepared[0].submission_event_seq=9;
  assert.equal((await project(late)).available,false);
  const corrupt=await fixture();corrupt.human_replies.human_message_events[0].text_sha256=H("a");
  assert.equal((await project(corrupt)).available,false);
});

test("prepared order, duplicate identities, completeness and combined count are bounded",async()=>{
  const raw=await fixture(), p=raw.human_replies.prepared[0];
  for(const patch of [
    {execution_id:"other",attempt_id:"other-attempt",submission_event_seq:49,submission_event_hash:H("6")},
    {execution_id:"other",attempt_id:"other-attempt",submission_event_seq:51,submission_event_hash:H("5")},
    {execution_id:"prepared",attempt_id:"other-attempt",submission_event_seq:51,submission_event_hash:H("6")},
    {execution_id:"other",attempt_id:"prepared-attempt",submission_event_seq:51,submission_event_hash:H("6")},
  ]) {
    const bad=structuredClone(raw);bad.human_replies.prepared.push({...p,...patch});
    assert.equal((await project(bad)).available,false);
  }
  for(const patch of [{prepared:undefined},{prepared_coverage:undefined},{prepared_coverage:"all_queued"},
    {prepared:[] ,unknown_authority:true},{prepared:Array(17).fill(p)}])
    assert.equal((await project({human_replies:{...raw.human_replies,...patch}})).available,false);
  const sixteen=structuredClone(raw);
  sixteen.human_replies.prepared=Array.from({length:16},(_,i)=>({...p,execution_id:`prepared-${i}`,attempt_id:`attempt-${i}`,
    submission_event_seq:50+i,submission_event_hash:(100+i).toString(16).padStart(64,"0")}));
  assert.equal((await project(sixteen)).available,false); // 16 prepared +1 pending
  sixteen.human_replies.pending=[];
  assert.equal((await project(sixteen)).available,true); // Same request SHA is legitimate.
});

test("legacy schemas1/2/unavailable3 remain byte-equivalent projections; unsolicited prepared is not admitted",async()=>{
  const legacy=await import(new URL("../../../work/research-lab-alpha/prepared-context-ui-1300-baseline/src/visibleReplies.ts",import.meta.url).href);
  for(const version of [1,2]) {
    const raw=await fixture();raw.human_replies.schema_version=version;
    // Legacy ignores unsolicited fields; it never gains new prepared choices.
    const actual=await project(raw);
    assert.deepEqual(actual,await legacy.visibleRepliesProjection(raw,session,branches));
    assert.equal(actual.available && actual.prepared,undefined);
    assert.equal(contextRequests(actual).some(row=>row.source==="prepared"),false);
  }
  const raw=await fixture();
  const unavailable={human_replies:{schema_version:3,availability:"unavailable",human_session_id:"owner",
    head:session.head,read_only:true,reason:"validation_failed_or_uncertain",
    human_message_events:raw.human_replies.human_message_events,text_available:false,accessor_available:false,
    resend_authorized:false,complete_delivery_asserted:false,scientific_agreement:"not_asserted"}};
  assert.deepEqual(await project(unavailable),await legacy.visibleRepliesProjection(unavailable,session,branches));
  assert.deepEqual(contextRequests(await project(unavailable)),[]);
});

test("received complete text accessor stays schema2 even under new available-section4",async()=>{
  const raw=await fixture(), reply=raw.human_replies.replies[0];
  reply.text_omission="snapshot_text_budget";reply.complete_text_outcome_id=reply.outcome_id;reply.text=null;
  const result=await project(raw);assert.equal(result.available,true);
  if(!result.available || result.entries[1].kind!=="reply")return;
  const body={...reply,text:"Public response",schema_version:2,read_only:true,complete_normalized_text:true,head:session.head};
  assert.equal((await validateCompleteReply(body,result.entries[1].reply,session.head)).text,"Public response");
  await assert.rejects(validateCompleteReply({...body,schema_version:4},result.entries[1].reply,session.head));
});

test("new advertisement maps only exact4/section2 and available4 or unavailable3; old joins remain",()=>{
  const raw:any=advertisedContinuityFixture();
  raw.supported_read_models={schema:"onesesh-supported-read-models/4",human_continuity:"onesesh-continuity/2",human_replies:"onesesh-reply-section/2"};
  raw.human_continuity.schema="onesesh-continuity/2";
  for(const input of raw.human_continuity.inputs) if(input.destination) input.destination.assembly_membership="current";
  raw.human_replies.schema_version=4;raw.human_replies.prepared=[];raw.human_replies.prepared_coverage="owned_finite_director_only";
  const read=(v:any)=>advertisedOwnerContinuity(v,conversationProjection(v));
  assert.equal(read(raw).phase,"ready");
  for(const patch of [{human_replies:"onesesh-reply-section/1"},{human_continuity:"onesesh-continuity/1"},
    {schema:"onesesh-supported-read-models/5"},{authority:true}]) {
    assert.equal(read({...raw,supported_read_models:{...raw.supported_read_models,...patch}}).phase,"unavailable");
  }
  for(const patch of [{schema_version:2},{schema_version:1},{human_session_id:"foreign"},{head:H("f")}])
    assert.equal(read({...raw,human_replies:{...raw.human_replies,...patch}}).phase,"unavailable");
  raw.human_replies={schema_version:3,availability:"unavailable",human_session_id:raw.configured_human_session_id,
    head:raw.head,read_only:true,reason:"validation_failed_or_uncertain",human_message_events:raw.human_replies.human_message_events,
    text_available:false,accessor_available:false,resend_authorized:false,complete_delivery_asserted:false,scientific_agreement:"not_asserted"};
  assert.equal(read(raw).phase,"ready"); // Independently verified owner continuity only.
});
