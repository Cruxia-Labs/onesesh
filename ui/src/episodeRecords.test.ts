import test from "node:test";
import assert from "node:assert/strict";
import {episodeRecordList, episodeRecordDetail, episodeOpenReview} from "./episodeRecords.ts";
import {conversationBytes, conversationCanonical, conversationSha} from "./rustConversation.ts";
import {RustConversationClient} from "./rustConversationApi.ts";
import type {EpisodeSnapshot} from "./episodeWorkbench.ts";

const hash = "c".repeat(64);
const scope = {generation:"gen", session:"ses", investigation:"inv", limit:3};
const page = {schema:"episode-records/1", read_only:true, generation:"gen", session_id:"ses",
  investigation_id:"inv", head:hash, offset:0, limit:3, total_slots:4, next_offset:3,
  items:[{accessible:true,record_id:"a",kind:"hypothesis"}, {accessible:false}, {accessible:true,record_id:"z",kind:"decision"}]};

test("scoped pages preserve redacted registry slots and require one snapshot across pages", () => {
  assert.deepEqual(episodeRecordList(page,scope).items, [
    {accessible:true,id:"a",kind:"hypothesis"}, {accessible:false}, {accessible:true,id:"z",kind:"decision"}]);
  assert.equal(episodeRecordList({...page,offset:3,items:[{accessible:false}],next_offset:null},
    {...scope,expectedHead:hash,offset:3}).nextOffset,null);
  assert.deepEqual(episodeRecordList({...page,items:[],next_offset:null,total_slots:0},scope).items,[]);
  for (const patch of [{head:"bad"}, {investigation_id:"elsewhere"}, {session_id:"other"}, {generation:"stale"}, {read_only:false},
    {offset:1}, {next_offset:null}, {items:[]}, {items:[...page.items].reverse()},
    {items:[page.items[0], {accessible:false,record_id:"revoked"},page.items[2]]}])
    assert.throws(()=>episodeRecordList({...page,...patch},scope));
  assert.throws(()=>episodeRecordList(page,{...scope,expectedHead:"b".repeat(64)}));
  assert.throws(()=>episodeRecordList({...page,offset:3,items:[{accessible:false}],next_offset:null},{...scope,offset:3}));
});

const document = {schema_version:1,kind:"observation",statement:"A generated result Δ.",
  sources:[{kind:"artifact",grant_id:"evidence"}, {kind:"accepted_evaluation",evaluation_id:"eval",evaluation_version:1,grant_id:"evidence"},
    {kind:"native_concept",preparation_id:"prep",preparation_version:4,concept_id:"cf15fc00-75c5-4851-a1fa-ebd8f6edcccf"}],
  dependencies:[{record_id:"earlier",kind:"declared",version:1}],revises:null};
async function fixture(doc = document) {
  const raw = conversationCanonical(doc);
  return {document_json:raw, record:{key:"scientific_record:r1",kind:"scientific_record",version:1,
    data:{investigation_id:"inv",record_id:"r1",kind:doc.kind,sources:doc.sources,dependencies:doc.dependencies,
      revises:doc.revises,scientific_validity_established:false,grant_bindings:[
        {grant_id:"evidence",artifact_sha256:hash,version:3}, {grant_id:"inherited",artifact_sha256:"a".repeat(64),version:4}],
      document:{size_bytes:conversationBytes(raw),sha256:await conversationSha(raw)}}},
    review_state:{key:"scientific_review_state:r1",kind:"scientific_review_state",version:3,data:{record_id:"r1",open_review_ids:["review-1"]}}};
}
test("original record bytes, review state and only directly cited grant bindings reach the reader",async()=>{
  const f = await fixture();
  const result = await episodeRecordDetail(f,"inv","r1");
  assert.equal(result.documentJson,f.document_json);
  assert.deepEqual(result.openReviewIds,["review-1"]);
  assert.deepEqual(result.sources,document.sources);
  assert.deepEqual(result.dependencies,document.dependencies);
  assert.deepEqual(result.citedEvidence,[{grantId:"evidence",version:3,digest:hash}]);
});
test("tampering, different scopes, invalid review or wrong grant bindings refuse an otherwise valid record",async()=>{
  const f = await fixture(), data = f.record.data;
  await assert.rejects(episodeRecordDetail(f,"other","r1"));
  await assert.rejects(episodeRecordDetail(f,"inv","other"));
  for (const patch of [{document_json:f.document_json.replace("result","resulT")}, {review_state:{...f.review_state,key:"scientific_review_state:other"}},
    {review_state:{...f.review_state,data:{record_id:"r1",open_review_ids:["review-1","review-1"]}}}])
    await assert.rejects(episodeRecordDetail({...f,...patch},"inv","r1"));
  for (const patch of [{sources:[]}, {dependencies:[]}, {kind:"contradiction"}, {scientific_validity_established:true},
    {grant_bindings:data.grant_bindings.slice(1)}, {grant_bindings:[...data.grant_bindings,data.grant_bindings[0]]},
    {grant_bindings:[{...data.grant_bindings[0],version:0}]}, {document:{...data.document,size_bytes:f.document_json.length}}])
    await assert.rejects(episodeRecordDetail({...f,record:{...f.record,data:{...data,...patch}}},"inv","r1"));
});
test("a matching new digest cannot turn malformed source or dependency versions into evidence",async()=>{
  for (const doc of [{...document,sources:[{...document.sources[1],evaluation_version:2}]},
    {...document,dependencies:[{...document.dependencies[0],version:2}]},
    {...document,dependencies:[document.dependencies[0],document.dependencies[0]]}])
    await assert.rejects(episodeRecordDetail(await fixture(doc),"inv","r1"));
});

test("cited evidence stays private across an authority change and inherited grants never fetch bytes", async () => {
  const episode: EpisodeSnapshot = {generation:"gen",head:hash,session:"ses",sessionVersion:1,actionVersion:0,
    investigation:{id:"inv",session:"ses",version:1,mode:"exploration",question:"Generated question"},
    action:{status:"not_recorded"},source:null,forecast:{status:"not_supplied"},progress:{status:"unavailable",reason:"not_supplied"}};
  const f = await fixture(), text = "Generated cited bytes Δ.", bytes = new TextEncoder().encode(text);
  const digest = await conversationSha(text);
  f.record.data.grant_bindings[0].artifact_sha256 = digest;
  const cited = {grantId:"evidence",version:3,digest};
  const inherited = {grantId:"inherited",version:4,digest:"a".repeat(64)};
  const info = {generation:"gen",head:hash,schema_version:1,sequence:8};
  const base = "/v2/sessions/ses/investigations/inv";
  const recordPath = base + "/records/r1?generation=gen&expected_head=" + hash;
  const evidencePath = base + "/evidence/evidence/3?generation=gen";
  const calls: string[] = [];
  let after = info;
  const client = new RustConversationClient("fixture-token", async (path, init) => {
    assert.equal(init?.method,"GET");
    assert.equal(init?.body,undefined);
    calls.push(String(path));
    if (path === recordPath) return Response.json(f);
    if (path === evidencePath) return new Response(bytes, {headers:{
      "content-type":"application/octet-stream","content-length":String(bytes.length),"x-artifact-sha256":digest,"cache-control":"no-store"}});
    assert.equal(path,"/v2/info");
    return Response.json(after);
  });
  const read = (binding: typeof cited) => client.readCitedEvidence(episode,"r1",binding,new AbortController().signal);
  const expected = [recordPath,evidencePath,"/v2/info"];
  assert.deepEqual(await read(cited),bytes);
  assert.deepEqual(calls.splice(0),expected);
  for (const changed of [{...info,head:"b".repeat(64),sequence:9},{...info,generation:"other"}]) {
    after = changed;
    await assert.rejects(read(cited), /lab changed during the evidence read/i);
    assert.deepEqual(calls.splice(0),expected);
  }
  after = info;
  await assert.rejects(read(inherited), /does not cite that evidence/i);
  assert.deepEqual(calls,[recordPath]);
});

const review = {schema:"episode-open-review/1", read_only:true, generation:"gen", session_id:"ses", investigation_id:"inv",
  head:hash, record_id:"child-choice", review_id:"review-1", assessment_id:"assessment", trigger_record_id:null,
  reasons:[{changed_record_id:"observation", via_record_id:"interpretation", dependency_kind:"declared"}],
  reason_source:{grant_id:"reason", version:2, artifact_sha256:hash}};

test("an open review matches its selected episode, record, head and original reason grant", () => {
  const read = (value: unknown) => episodeOpenReview(value, {...scope, expectedHead:hash}, "child-choice", "review-1");
  assert.deepEqual(read(review), {id:"review-1",assessment:"assessment",triggerRecord:null,
    reasons:[{changed:"observation",via:"interpretation",dependencyKind:"declared"}],
    source:{grantId:"reason",version:2,digest:hash}});
  for (const patch of [{record_id:"other"}, {review_id:"other"}, {head:"a".repeat(64)}, {session_id:"other"},
    {generation:"other"}, {investigation_id:"other"}, {read_only:false}, {assessment_id:""}, {reasons:[]},
    {reasons:[{...review.reasons[0],dependency_kind:"proven"}]}, {reason_source:{...review.reason_source,version:0}},
    {reason_source:{...review.reason_source,artifact_sha256:"unknown"}}, {trigger_record_id:"also-a-trigger"},
    {reason_source:null}, {reason_source:null,trigger_record_id:"invalid id"}, {private_content:"unexpected"}]) {
    assert.throws(() => read({...review, ...patch}));
  }
});

test("a publication-driven review distinguishes the new publication from the record it revised and its dependent", () => {
  const r = episodeOpenReview({...review, record_id:"dependent-C", trigger_record_id:"publication-B", reason_source:null,
    reasons:[{changed_record_id:"original-A",via_record_id:"original-A",dependency_kind:"declared"}]},
    {...scope,expectedHead:hash},"dependent-C",review.review_id);
  assert.equal(r.triggerRecord, "publication-B");
  assert.deepEqual(r.reasons, [{changed:"original-A",via:"original-A",dependencyKind:"declared"}]);
  assert.equal(r.source, null);
});

test("reading an explicit review joins the verified reason bytes and refuses a changed ledger", async () => {
  const episode: EpisodeSnapshot = {generation:"gen",head:hash,session:"ses",sessionVersion:1,actionVersion:0,
    investigation:{id:"inv",session:"ses",version:1,mode:"exploration",question:"Generated question"},
    action:{status:"not_recorded"},source:null,forecast:{status:"not_supplied"},progress:{status:"unavailable",reason:"not_supplied"}};
  const reason = "Recheck the invented observation.", bytes = new TextEncoder().encode(reason), sha = await conversationSha(reason);
  const path = "/v2/sessions/ses/investigations/inv/records/child-choice/reviews/review-1?generation=gen&expected_head=" + hash;
  const grantPath = "/v2/sessions/ses/investigations/inv/evidence/reason/2?generation=gen&expected_head=" + hash;
  const calls: string[] = [];
  let head = hash, granted = true, explicit = true;
  const client = new RustConversationClient("test-token", async (url, init) => {
    assert.equal(init.method, "GET"); assert.equal(init.body, undefined); calls.push(url);
    if (url === path) return granted ? Response.json({...review,trigger_record_id:explicit ? null : "publication",
      reason_source:explicit ? {...review.reason_source,artifact_sha256:sha} : null}) : Response.json({}, {status:404});
    if (url === grantPath) return new Response(bytes, {headers:{"content-type":"application/octet-stream",
      "content-length":String(bytes.length),"x-artifact-sha256":sha,"cache-control":"no-store"}});
    assert.equal(url, "/v2/info");
    return Response.json({generation:"gen",head,schema_version:1,sequence:8});
  });
  const read = () => client.readOpenReview(episode, "child-choice", "review-1", new AbortController().signal);
  assert.deepEqual((await read()).bytes, bytes);
  assert.deepEqual(calls.splice(0), [path, grantPath, "/v2/info"]);
  head = "a".repeat(64);
  await assert.rejects(read(), /lab changed during the evidence read/i);
  assert.deepEqual(calls.splice(0), [path, grantPath, "/v2/info"]);
  head = hash; explicit = false;
  assert.equal((await read()).bytes, null); assert.deepEqual(calls.splice(0), [path]);
  granted = false;
  await assert.rejects(read()); assert.deepEqual(calls, [path]);
});
