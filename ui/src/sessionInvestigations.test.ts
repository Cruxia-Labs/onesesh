import assert from "node:assert/strict";
import test from "node:test";
import {RustConversationClient} from "./rustConversationApi.ts";

const original = {generation:"lab",schema_version:22,sequence:40,head:"a".repeat(64)};
const signal = new AbortController().signal;
function page(ids: string[], next: string | null) {
  return {schema:"session-investigations/1",read_only:true,generation:"lab",session_id:"s1",head:original.head,
    items:ids.map(id => ({investigation_id:id,version:2,question:"Question "+id,mode:"planning"})),next_cursor:next};
}
const ids = Array.from({length:20}, (_,i) => "i"+(i+1).toString().padStart(2,"0"));

test("subsequent pages use the same head and do not write", async () => {
  const paths: string[] = [];
  const api = new RustConversationClient("generated", async (url,options) => {
    assert.equal(options.method,"GET"); assert.equal(options.body,undefined); paths.push(url);
    return Response.json(paths.length === 1 ? page(ids,ids[19]) : page(["i21"],null));
  });
  const first = await api.listInvestigations(original,"s1",signal);
  assert.deepEqual(first.items.map(i=>i.id),ids);
  assert.equal(first.items[0].session,"s1");
  const last = await api.listInvestigations(original,"s1",signal,first);
  assert.equal(last.next,null);
  assert.deepEqual(paths,["/v2/sessions/s1/investigations?limit=20",
    "/v2/sessions/s1/investigations?limit=20&after=i20&expected_head="+original.head]);
});

test("scope, ordering, cursor and generation mismatches do not expose a partial page", async () => {
  const first = {head:original.head,items:[],next:"i20"};
  const good = page(["i21"],null);
  const invalid = [{...good,generation:"another"},{...good,read_only:false},{...good,session_id:"s2"},
    {...good,head:"b".repeat(64)},page(["i20"],null),page(["i22","i21"],null),page(["i21"],"i21"),
    {...good,items:[{...good.items[0],mode:"operator"}]}];
  for (const raw of invalid) {
    const api = new RustConversationClient("generated",async () => Response.json(raw));
    await assert.rejects(api.listInvestigations(original,"s1",signal,first));
  }
  const api = new RustConversationClient("generated",async () => {throw Error("unexpected network");});
  await assert.rejects(api.listInvestigations(original,"s1/other",signal),/does not match/);
});
