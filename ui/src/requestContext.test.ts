import { test } from "node:test";
import assert from "node:assert/strict";
import { parseRequestContext, requestContextSupported } from "./requestContext.ts";
import { getRequestContext, ReadCoordinator } from "./api.ts";

const hash = "a".repeat(64);
const expected = {owner:"owner", request:{execution_id:"execution", attempt_id:"attempt", request_sha256:hash}, head:"b".repeat(64)};
function fixture() {
  return {schema:"request-context/1",human_session_id:"owner",...expected.request,
    request_session_version:2,head:expected.head,read_only:true,dispatch_authorized:false,retry_authorized:false,
    selection_supported:false,availability:"available",reason:null,prepared_at_head:"c".repeat(64),
    manifest_sha256:"d".repeat(64),request_bytes:1000,
    delivery:{state:"prepared",outcome_id:null}, coverage:{candidate_universe:"immutable_scope_and_owned_result_grants",
      visible_occurrences:"typed_human_inputs_initial_evidence_and_tool_results",private_protocol:"not_exposed",complete_prompt_visible:false},
    items:[{id:`context_${hash}`,kind:"evidence",label:"Permitted evidence",source_ref:{sha256:hash},source_sha256:hash,
      source_bytes:25,available:true,selected:true,omission_reason:null,
      occurrences:[{message_index:1,content_path:["content_json","evidence",0],json_value_bytes:40}],selectable:false}]};
}
function parse(value: unknown) { return parseRequestContext(value,expected); }

test("available, included and acknowledged are independent facts", () => {
  const raw=fixture();
  const first=parse(raw);
  assert.equal(first.items[0].available,true);
  assert.equal(first.items[0].selected,true);
  assert.equal(first.delivery.state,"prepared");
  raw.items[0].selected=false;
  raw.items[0].occurrences=[];
  (raw.items[0] as unknown as {omission_reason:string}).omission_reason="not_in_request";
  assert.equal(parse(raw).items[0].selected,false);
  assert.equal(first.items[0].selected,true,"output is detached from supplied mutable JSON");
});

test("legacy unavailable coverage remains unknown, not an empty verified prompt", () => {
  const raw={...fixture(),availability:"unavailable",reason:"manifest_not_retained",prepared_at_head:null,
    manifest_sha256:null,request_bytes:null,items:[],delivery:{state:"acknowledgement_unknown",outcome_id:null}};
  assert.equal(parse(raw).availability,"unavailable");
  assert.throws(()=>parse({...raw,delivery:{state:"prepared",outcome_id:null}}));
});

test("owner, original attempt, request and snapshot must all match", () => {
  for (const [key,value] of Object.entries({human_session_id:"other",execution_id:"other",attempt_id:"other",
    request_sha256:"e".repeat(64),head:"f".repeat(64)})) assert.throws(()=>parse({...fixture(),[key]:value}));
});

test("unknown private fields, invalid placement and inconsistent selection fail closed", () => {
  assert.throws(()=>parse({...fixture(),private_continuation:"not visible"}));
  for (const change of [{selected:false},{omission_reason:"not_in_request"},{source_ref:{sha256:hash,body:"not visible"}},
    {occurrences:[{message_index:1,content_path:["private","reasoning"],json_value_bytes:10}]},
    {source_bytes:Number.MAX_SAFE_INTEGER+1}]) {
    const raw=fixture(); Object.assign(raw.items[0],change); assert.throws(()=>parse(raw));
  }
  const raw=fixture(); raw.items.push(raw.items[0]); assert.throws(()=>parse(raw));
  assert.throws(()=>parse({...fixture(),delivery:{state:"request_acknowledged",outcome_id:null}}));
});

test("capability cannot silently enable selection or source-body access", () => {
  const capability={schema:"request-context/1",query:"/api/request-context/{execution_id}",selection_supported:false,source_body_accessor:false};
  assert.equal(requestContextSupported({supported_request_context:capability}),true);
  for (const changed of [{selection_supported:true},{source_body_accessor:true},{query:"/api/anything"},{extra:true}])
    assert.equal(requestContextSupported({supported_request_context:{...capability,...changed}}),false);
});

test("accessor performs only authenticated exact-bound GET; invalid references do not fetch", async () => {
  const original=globalThis.fetch;
  const observed: {url:string;init?:RequestInit}[]=[];
  globalThis.fetch=async (url,init)=>{observed.push({url:String(url),init}); return new Response(JSON.stringify(fixture()),{status:200});};
  try {
    await getRequestContext("synthetic-token",expected,new AbortController().signal);
    assert.equal(observed.length,1);
    const call=observed[0];
    assert.equal(call.init?.method,"GET"); assert.equal(call.init?.cache,"no-store");
    assert.equal(call.init?.credentials,"omit"); assert.equal(call.init?.redirect,"error");
    assert.equal((call.init?.headers as Record<string,string>).Authorization,"Bearer synthetic-token");
    const url=new URL(call.url,"https://lab.invalid");
    assert.equal(url.pathname,"/api/request-context/execution");
    assert.equal(url.searchParams.get("attempt_id"),"attempt");
    assert.equal(url.searchParams.get("request_sha256"),hash);
    assert.equal(url.searchParams.get("head"),expected.head);
    await assert.rejects(getRequestContext("synthetic-token",{...expected,request:{...expected.request,execution_id:"../foreign"}},new AbortController().signal));
    assert.equal(observed.length,1);
  } finally {globalThis.fetch=original;}
});

test("refresh or disconnect cancels a context read even if transport ignores abort", async () => {
  const coordinator=new ReadCoordinator();
  let finish!: (value:string)=>void;
  const pending=coordinator.run(()=>new Promise<string>(resolve=>{finish=resolve;}));
  coordinator.cancel(); finish("obsolete-owner-context");
  assert.deepEqual(await pending,{current:false});
});
