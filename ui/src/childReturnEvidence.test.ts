import assert from "node:assert/strict";
import test from "node:test";
import {childReturnGrant, readChildReturn} from "./childReturnEvidence.ts";
import {conversationCanonical as canonical, conversationSha as sha} from "./rustConversation.ts";

const scope = {generation: "g", session: "s", investigation: "i"};
async function fixture() {
  const gid = await childReturnGrant(scope.investigation), key = "scientific_grant:" + gid;
  const identity = {cohort_manifest_sha256: "a".repeat(64), proposal_sha256: "b".repeat(64), score_commitment_sha256: "c".repeat(64)};
  const body = (v: unknown) => new TextEncoder().encode(canonical(v));
  const check = {schema:"catechism-supervised-check-result/1", ...identity, instrument:"fixture", executed_by:"fixture", authorized_by:"fixture", result:"12\n9"};
  const binding = {grant_id:"result", version:2, sha256:await sha(canonical(check)), size_bytes:body(check).length};
  const reply = {schema:"catechism-child-check-response/1", ...identity, case:"companion", model_id:"m",
    result_grant:binding, prompt_sha256:"e".repeat(64), context_sha256:"f".repeat(64), response_sha256:"1".repeat(64), decoded_text:"Complete reply"};
  const archive = {schema:"catechism-retained-child-return/1", generation:"g", arm:{investigation_id:"i",session_id:"s",context_id:"ctx"},
    verified_at_head:"0".repeat(64), reply};
  const data = {grant_id:gid, investigation_id:"i", active:true, provider_disclosure:false, artifact_sha256:await sha(canonical(archive)), size_bytes:body(archive).length};
  const command = {schema_version:2,command_id:gid,type:"science.grant",expected_head:archive.verified_at_head,
    payload:{grant_id:gid, investigation_id:"i", active:true, provider_disclosure:false, artifact_sha256:data.artifact_sha256, source_grant_ids:["result","source"]},
    preconditions:{[key]:0,"scientific_grant:source":4,"scientific_grant:result":2}};
  const receipt = {command_id:gid,request_hash:await sha(canonical(command)),sequence:23,head:"d".repeat(64),outcome:{entity_key:key,version:1}};
  const used: string[] = [];
  const reads = {grant:async () => ({key,kind:"scientific_grant",version:1,data}), context:async () => ({context:{key:"research_context:ctx",
    kind:"research_context",data:{bindings:{investigation_id:"i",human_session_id:"s",grant_bindings:[{grant_id:"source",version:4}]}}}}),
    receipt:async () => receipt, evidence:async ({grantId}: {grantId:string}) => {
      used.push(grantId); return grantId === gid ? body(archive) : body(check);
    }};
  return {reads, used, gid, receipt, check, data};
}

test("retained check requires the original source versions and the matching scoring round", async () => {
  const f = await fixture();
  assert.equal((await readChildReturn(scope,f.reads))?.answer,"Complete reply");
  assert.deepEqual(f.used,[f.gid,"result"]);
  f.used.length = 0; f.receipt.request_hash = "0".repeat(64);
  await assert.rejects(readChildReturn(scope,f.reads));
  assert.deepEqual(f.used,[f.gid]);
  const other = await fixture();
  other.check.score_commitment_sha256 = "d".repeat(64);
  await assert.rejects(readChildReturn(scope,other.reads));
});

test("a withdrawn, replaced or ungranted child reply yields no evidence", async () => {
  const f = await fixture();
  f.data.active = false;
  assert.equal(await readChildReturn(scope,f.reads),null);
  assert.equal(await readChildReturn(scope,{...f.reads,grant:async () => null}),null);
  assert.deepEqual(f.used,[]);
  f.data.active = true;
  await assert.rejects(readChildReturn({...scope,investigation:"sibling"},f.reads));
  assert.deepEqual(f.used,[]);
});
