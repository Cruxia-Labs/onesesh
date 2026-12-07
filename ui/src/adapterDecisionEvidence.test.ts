import test from "node:test";
import assert from "node:assert/strict";
import {adapterCaseRows, adapterDecisionSources, trainingRespondsTo, type AdapterSources} from "./adapterDecisionEvidence.ts";
import {conversationCanonical, conversationSha} from "./rustConversation.ts";

const roles = ["selection","candidate","protocol","readback"] as const;
const id = async (kind: string, ...parts: string[]) => "cx-" + kind + "-" +
  await conversationSha(conversationCanonical(["catechism-codex/1",kind,"inv",...parts]));

test("adapter sources match the decision, investigation, source roles and grant versions", async () => {
  const sources = await Promise.all(roles.map(async (role, i) => {
    const digest = String(i).repeat(64);
    return {grantId:await id("fork-source",role,digest),digest,version:1};
  }));
  const record = await id("fork-decision",sources[1].digest);
  const bindings = [...sources,...["opening","result","revision"].map(grantId => ({grantId,digest:"f".repeat(64),version:1}))];
  assert.deepEqual(await adapterDecisionSources("inv",record,bindings),Object.fromEntries(roles.map((r,i)=>[r,sources[i]])));
  for (const altered of [bindings.slice(0,6), [sources[1],sources[0],...bindings.slice(2)],
    [{...sources[0],version:2},...bindings.slice(1)]]) {
    assert.equal(await adapterDecisionSources("inv",record,altered),null);
  }
  assert.equal(await adapterDecisionSources("other",record,bindings),null);
  assert.equal(await adapterDecisionSources("inv","ordinary-decision",bindings),null);
});

test("case view accepts only a bound comparison and preserves literal model outputs", () => {
  const sources = Object.fromEntries(roles.map((role,i) => [role,{grantId:role,digest:String(i).repeat(64),version:1}])) as AdapterSources;
  const row = {id:"pick",role:"development",parent:{text:"A"},child:{text:"B\n"},adapter_off:{text:"A"},parent_correct:false,child_correct:true};
  const report = {schema:"catechism-adapter-development-readback/3",selection_sha256:sources.selection.digest,
    candidate_sha256:sources.candidate.digest,protocol_sha256:sources.protocol.digest,development_passed:false,
    cases:[row,{...row,id:"keep",role:"preservation"}]};
  const read = (obj: unknown) => adapterCaseRows(new TextEncoder().encode(JSON.stringify(obj)),sources);
  assert.equal(read(report)?.cases[0].child,"B\n");
  assert.equal(read({...report,schema:"catechism-adapter-development-readback/2"})?.passed,false);
  for (const patch of [{schema:"catechism-adapter-development-diagnostic/1"},{selection_sha256:"0"},
    {candidate_sha256:"0"},{protocol_sha256:"0"},{cases:[row,row]},{cases:[null,row]}]) assert.equal(read({...report,...patch}),null);
});

test("training links the original decision only within its registered episode and evidence set", () => {
  const scope = {generation:"generation", session:"s1", investigation:"i1"};
  const cited = Array.from({length:7}, (_,i) => ({grantId:"grant-"+i, version:2, digest:String(i).repeat(64)}));
  const selection = {schema:"catechism-local-learn-selection/1", episode:{generation:"generation",session_id:"s1",investigation_id:"i1"},
    responds_to_sha256:cited[4].digest, intervention:{evidence:cited.slice(4).reverse().map(b => ({visibility:"evidence",sha256:b.digest}))}};
  const read = (obj: unknown, refs=cited) => trainingRespondsTo(new TextEncoder().encode(JSON.stringify(obj)),scope,refs);
  assert.deepEqual(read(selection),cited[4]);
  for (const patch of [{schema:"unknown"},{responds_to_sha256:cited[5].digest},{episode:{...selection.episode,session_id:"s2"}},
    {episode:{...selection.episode,investigation_id:"other"}},{episode:{...selection.episode,generation:"other"}},
    {intervention:{evidence:[null,...selection.intervention.evidence.slice(1)]}}]) assert.equal(read({...selection,...patch}),null);
  assert.equal(read(selection,cited.slice(1)),null);
  assert.equal(read(selection,[...cited.slice(0,6),cited[4]]),null);
});
