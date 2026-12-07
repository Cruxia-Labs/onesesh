import assert from "node:assert/strict";
import test from "node:test";
import {textDigest, unavailableReplySection, visibleRepliesProjection} from "./visibleReplies.ts";
import {advertisedOwnerContinuity} from "./advertisedContinuity.ts";
import {conversationProjection} from "./oneseshProjection.ts";
import {advertisedContinuityFixture} from "../tests/continuity158.fixture.ts";
import type {HumanSnapshot} from "./onesesh.ts";

const head="a".repeat(64), session:HumanSnapshot={schema_version:1,read_only:true,session_id:"owner",head,
  version:2,focus_branch_id:"branch",attention_events:[],messages:[{message_id:"message",ordinal:2,
    branch_id:"branch",text:"Retained owner question"}]};
function unavailable(events:unknown[]) {
  return {schema_version:3,availability:"unavailable",human_session_id:"owner",head,read_only:true,
    reason:"validation_failed_or_uncertain",human_message_events:events,text_available:false,accessor_available:false,
    resend_authorized:false,complete_delivery_asserted:false,scientific_agreement:"not_asserted"};
}
async function events() {
  return [{message_id:"message",ordinal:2,branch_id:"branch",event_seq:10,event_hash:"b".repeat(64),
    text_sha256:await textDigest(session.messages[0].text),text_bytes:new TextEncoder().encode(session.messages[0].text).length}];
}
test("typed section unavailability is intentional, never a verified empty reply list",async()=>{
  const value=unavailable(await events()),before=JSON.stringify(value);
  const view=await visibleRepliesProjection({human_replies:value},session,[{branch_id:"branch",label:"Research"}]);
  assert.equal(view.available,false);
  if(!view.available)assert.ok(view.reason.startsWith("Reply section unavailable:"));
  assert.equal("entries" in view,false);assert.equal("pending" in view,false);
  assert.equal(JSON.stringify(value),before);
});
test("unavailability contract remains closed and does not waive owner chronology proofs",async()=>{
  const base=unavailable(await events());
  for(const patch of [{reason:"PRIVATE_EXCEPTION"},{human_session_id:"foreign"},{head:"c".repeat(64)},
    {read_only:false},{text_available:true},{accessor_available:true},{resend_authorized:true},
    {replies:[]},{pending:[]},{raw_error:"PRIVATE"},{scientific_agreement:"confirmed"}]){
    const bad={...base,...patch};assert.equal(unavailableReplySection(bad,"owner",head),false);
    const view=await visibleRepliesProjection({human_replies:bad},session,[{branch_id:"branch",label:"Research"}]);
    assert.equal(view.available,false);
    if(!view.available)assert.ok(!view.reason.startsWith("Reply section unavailable:"));
  }
  for(const patch of [{text_sha256:head},{ordinal:3},{message_id:"foreign"},{branch_id:null},{event_seq:0}]){
    const changed={...base,human_message_events:[{...base.human_message_events[0] as object,...patch}]};
    const view=await visibleRepliesProjection({human_replies:changed},session,[{branch_id:"branch",label:"Research"}]);
    assert.equal(view.available,false);
    if(!view.available)assert.ok(!view.reason.startsWith("Reply section unavailable:"));
  }
});
test("independently joined owner continuity survives unavailable replies only under explicit registry3",()=>{
  const raw:any=advertisedContinuityFixture();
  raw.human_continuity.schema="onesesh-continuity/2";
  for(const input of raw.human_continuity.inputs)if(input.destination)input.destination.assembly_membership="current";
  raw.human_replies={...unavailable(raw.human_replies.human_message_events),
    human_session_id:raw.configured_human_session_id,head:raw.head};
  raw.supported_read_models={schema:"onesesh-supported-read-models/3",human_continuity:"onesesh-continuity/2",human_replies:"onesesh-reply-section/1"};
  const read=(value:any)=>advertisedOwnerContinuity(value,conversationProjection(value));
  assert.equal(read(raw).phase,"ready");
  for(const change of [(v:any)=>v.supported_read_models.schema="onesesh-supported-read-models/2",
    (v:any)=>v.supported_read_models.human_replies="onesesh-visible-replies/2",
    (v:any)=>v.human_replies.accessor_available=true,(v:any)=>v.human_replies.reason="other",
    (v:any)=>v.human_replies.human_message_events[0].event_hash=head]){
    const bad=structuredClone(raw);change(bad);assert.equal(read(bad).phase,"unavailable");
  }
});
