import assert from "node:assert/strict";
import test from "node:test";
import {RustConversationClient} from "./rustConversationApi.ts";
import {episodeForecast} from "./episodeForecast.ts";

const h = "a".repeat(64);
const source = {schema:"episode-return/1", generation:"gen", head:h, read_only:true, episode:{session_id:"ses", investigation:{
  key:"investigation:inv", kind:"investigation", version:2, data:{investigation_id:"inv", session_id:"ses", question:"Will error fall?",
    mode:"execution", accepted_plan_sha256:h}}}};
const recorded = {status:"recorded", origin:"fixture", investigator_id:"one", model:"model", route:"route", direction:"lower",
  metric:"post_edit_mse", prediction_command_id:"f1", plan_sha256:h, draw:{purpose:"fixture", world_count:256, seed:940000001, descriptor_sha256:h}};
const read = (forecast?: unknown) => episodeForecast({...source, episode:{...source.episode,forecast}}, "gen","ses","inv");
test("scoped return distinguishes missing, revoked, rehearsal and live forecast", () => {
  assert.equal(read().forecast.status,"not_supplied");
  for (const status of ["not_recorded","source_unavailable"]) assert.deepEqual(read({status}),{head:h, forecast:{status}});
  const result = read(recorded).forecast;
  assert.ok(result.status === "recorded" && result.origin === "fixture" && result.draw?.digest === h);
  assert.equal(read({...recorded,origin:"live_provider",draw:null}).forecast.status,"recorded");
});
test("malformed, cross-scope and fixture-as-live records are rejected", () => {
  for (const value of [{...recorded,origin:"live_provider"}, {status:"source_unavailable",model:"hidden"},
    {...recorded,direction:"certain"}, {...recorded,draw:{...recorded.draw,seed:0x100000000}}]) assert.throws(()=>read(value));
  for (const args of [["different","ses","inv"],["gen","other","inv"],["gen","ses","elsewhere"]]) {
    assert.throws(()=>episodeForecast(source,args[0],args[1],args[2]));
  }
});

test("forecast button's client operation sends one scoped authenticated GET", async () => {
  const calls: string[] = [];
  const client = new RustConversationClient("generated-token", async (path, init) => {
    calls.push(String(path));
    assert.equal(init?.method, "GET");
    assert.equal(init?.body, undefined);
    assert.equal(init?.cache, "no-store");
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer generated-token");
    return Response.json({...source, episode: {...source.episode, forecast: recorded}});
  });
  const snapshot = await client.readForecast({generation:"gen",head:h,sequence:18,schema_version:1},
    {id:"ses",version:1},"inv",new AbortController().signal);
  assert.deepEqual(calls,["/v2/sessions/ses/investigations/inv/return"]);
  assert.equal(snapshot.forecast.status,"recorded");
});
