import test from "node:test";
import assert from "node:assert/strict";
import {historyPath, historyTitle, readHistoryPage, selectContextMessage, type MessageView} from "./sessionMessageHistory.ts";
import {RustConversationClient, type ConversationFetch} from "./rustConversationApi.ts";

const session = "human", generation = "generated";
const head = "a".repeat(64), newer = "b".repeat(64);
const investigation: MessageView = {kind:"investigation", investigation:"B"};
const general: MessageView = {kind:"general"}, legacy: MessageView = {kind:"legacy"};
const signal = () => new AbortController().signal;
const row = (n: number, routing: number | null, owner: string | null) => ({
  key:`message:m${n}`, kind:"message", version:1, data:{session_id:session, message_id:`m${n}`,
    content:`Generated ${n}`, insertion_session_version:n, ...(routing === null ? {} :
      {routing_focus_version:routing,routing_investigation_id:owner})},
});
function page(view: MessageView, items: ReturnType<typeof row>[], next: number, more = false) {
  return {schema:"session-message-history/1",session_id:session,generation,view:view.kind,
    investigation_id:view.kind === "investigation" ? view.investigation : null, snapshot:head, items, next_cursor:next, has_more:more};
}
const parse = (view: MessageView, items: ReturnType<typeof row>[]) =>
  readHistoryPage(page(view,items,items.at(-1)?.data.insertion_session_version ?? 0),generation,session,view,20);

test("opening the normal timeline advertises optional views without another GET", async () => {
  for (const [advertised,recent] of [[false,false],[true,false],[true,true]]) {
    const info = {generation,schema_version:22,sequence:7,head}, calls: string[] = [];
    const client = new RustConversationClient("generated",async (path,init) => {
      calls.push(path); assert.equal(init.method,"GET");
      const headers = new Headers({"Content-Type":"application/json"});
      let data: unknown;
      if (path === "/v2/info") data = info;
      else if (decodeURIComponent(path) === "/v2/entities/session:human")
        data = {key:"session:human",kind:"session",data:{session_id:session},version:1};
      else {
        assert.equal(path,"/v2/sessions/human/messages?after=0&limit=20");
        if (advertised) headers.set("X-1sesh-Message-Views","1");
        if (recent) headers.set("X-1sesh-Recent-Message-Views","1");
        data = {items:[],has_more:false,next_cursor:0};
      }
      return new Response(JSON.stringify(data),{headers});
    });
    const opened = await client.readSession(info,session,0,signal());
    assert.equal(opened.session.messageViews, advertised || undefined);
    assert.equal(opened.session.recentMessageViews, recent || undefined);
    assert.equal(calls.length,4);
    if (!recent) {
      await assert.rejects(client.readMessageHistory(info,opened.session,general,signal(),undefined,"latest"));
      assert.equal(calls.length,4);
    }
  }
});

test("three historical classifications are disjoint; an explicitly cleared route is general", () => {
  const oldMessage = row(2,null,null), explicitlyGeneral = row(3,5,null), routedB = row(4,4,"B");
  assert.equal(parse(general,[explicitlyGeneral]).items[0].routing?.version,5);
  assert.equal(parse(legacy,[oldMessage]).items[0].routing,undefined);
  assert.equal(parse(investigation,[routedB]).items[0].routing?.investigation,"B");
  for (const [view, foreign] of [[general, oldMessage], [legacy, explicitlyGeneral], [investigation, explicitlyGeneral],
    [investigation, row(5,1,"A")]] as const) assert.throws(() => parse(view,[foreign]));
  assert.equal(historyTitle(investigation),"Messages for B");
  assert.equal(parse(investigation,[]).nextCursor,0);
});

test("a continuation pins session, investigation and snapshot and preserves insertion order", () => {
  const first = readHistoryPage(page(investigation,[row(5,2,"B"),row(9,4,"B")],14,true),generation,session,investigation,2);
  assert.equal(historyPath(session,investigation,2,first),`/v2/sessions/human/message-history?view=investigation&investigation_id=B&limit=2&after=14&snapshot=${head}`);
  const last = page(investigation,[row(20,7,"B")],30);
  const result = readHistoryPage(last,generation,session,investigation,2,first);
  assert.deepEqual(result.items.map(m => m.id),["m5","m9","m20"]);
  assert.throws(() => historyPath(session,general,2,first));
  assert.throws(() => historyPath("other",investigation,2,first));
  for (const override of [{session_id:"other"}, {generation:"other"}, {snapshot:newer}, {view:"general"},
    {investigation_id:"A"}, {next_cursor:14}, {items:[row(5,2,"B")]}])
    assert.throws(() => readHistoryPage({...last,...override},generation,session,investigation,2,first));
});

test("context keeps original complete messages across unrelated views in chronological order", () => {
  const b = parse(investigation,[row(11,1,"B")]).items[0];
  const old = parse(legacy,[row(2,null,null)]).items[0];
  const g = parse(general,[row(3,0,null)]).items[0];
  const selected = selectContextMessage(selectContextMessage([b],old,true),g,true);
  assert.deepEqual(selected.map(m => [m.id,m.content]),[["m2","Generated 2"],["m3","Generated 3"],["m11","Generated 11"]]);
  assert.deepEqual(selectContextMessage(selected,b,true),selected);
  assert.deepEqual(selectContextMessage(selected,old,false),[g,b]);
});

test("real client uses scoped GETs; a continuation retains its cut while refresh sees newer rows", async () => {
  const before = {schema_version:22,generation,sequence:100,head}, current = {...before};
  const calls: string[] = [];
  const transport: ConversationFetch = async (path,init) => {
    calls.push(path);
    assert.equal(init.method,"GET");
    assert.equal(new Headers(init.headers).get("Authorization"),"Bearer generated");
    const json = (obj: unknown) => new Response(JSON.stringify(obj),{headers:{"content-type":"application/json"}});
    if (path === "/v2/info") return json(current);
    if (decodeURIComponent(path) === "/v2/entities/session:human") return json({key:"session:human",kind:"session",version:87,data:{session_id:session}});
    const query = new URL(path,"http://localhost").searchParams;
    assert.equal(query.get("view"),"investigation"); assert.equal(query.get("investigation_id"),"B");
    if (query.has("after")) {
      assert.equal(query.get("snapshot"),head);
      return json(page(investigation,[row(47,3,"B")],71));
    }
    return json({...page(investigation,Array.from({length:20},(_,i) => row(i+3,2,"B")),42,true),snapshot:current.head});
  };
  const sessionRow = {id:session,version:1,messageViews:true}, client = new RustConversationClient("generated",transport);
  const first = await client.readMessageHistory(before,sessionRow,investigation,signal());
  assert.equal(first.history.items.length,20);
  current.sequence = 104; current.head = newer;
  const next = await client.readMessageHistory(before,sessionRow,investigation,signal(),first.history);
  assert.equal(next.history.items.length,21); assert.equal(next.history.snapshot,head);
  assert.equal((await client.readMessageHistory(before,sessionRow,investigation,signal())).history.snapshot,newer);
  assert.ok(calls.every(path => !path.endsWith("/focus") && !path.includes("/commands")));
  const count = calls.length;
  await assert.rejects(() => client.readMessageHistory(before,{id:session,version:1},general,signal()));
  assert.equal(calls.length,count);
});

function recentPage(view: MessageView, items: ReturnType<typeof row>[], cursor: number, more = false) {
  const {next_cursor: _unused, ...data} = page(view, items, cursor, more);
  return {...data, schema:"session-recent-message-history/1", previous_cursor:cursor};
}

test("latest and earlier filtered reads keep chronological order while a refresh finds a new arrival", async () => {
  const opened = {schema_version:22,generation,sequence:100,head}, current = {...opened};
  const sessionRow = {id:session,version:80,messageViews:true,recentMessageViews:true};
  const queries: string[] = [];
  const client = new RustConversationClient("generated", async (path, init) => {
    assert.equal(init.method,"GET");
    assert.equal(new Headers(init.headers).get("Authorization"),"Bearer generated");
    let value: unknown;
    if (path === "/v2/info") value = current;
    else if (decodeURIComponent(path) === "/v2/entities/session:human")
      value = {key:"session:human",kind:"session",version:sessionRow.version,data:{session_id:session}};
    else {
      const url = new URL(path,"http://localhost");
      assert.equal(url.pathname,"/v2/sessions/human/recent-message-history");
      queries.push(url.search);
      if (url.searchParams.has("before")) {
        assert.equal(url.searchParams.get("before"),"41");
        assert.equal(url.searchParams.get("snapshot"),head);
        value = recentPage(investigation,[row(5,1,"B")],7);
      } else {
        const start = current.head === head ? 23 : 24;
        value = {...recentPage(investigation,Array.from({length:20},(_,i)=>row(start+i,3,"B")),41,true),snapshot:current.head};
      }
    }
    return new Response(JSON.stringify(value),{headers:{"content-type":"application/json"}});
  });
  const newest = await client.readMessageHistory(opened,sessionRow,investigation,signal(),undefined,"latest");
  const selected = selectContextMessage([],newest.history.items[3],true);
  current.head = newer; current.sequence++;
  const earlier = await client.readMessageHistory(newest.info,sessionRow,investigation,signal(),newest.history);
  assert.deepEqual(earlier.history.items.map(m=>m.insertionVersion),[5,...Array.from({length:20},(_,i)=>23+i)]);
  assert.equal(earlier.history.hasMore,false);
  assert.equal(earlier.history.snapshot,head);
  const refreshed = await client.readMessageHistory(earlier.info,sessionRow,investigation,signal(),undefined,"latest");
  assert.equal(refreshed.history.snapshot,newer);
  assert.deepEqual(refreshed.history.items.map(m=>m.insertionVersion),Array.from({length:20},(_,i)=>24+i));
  assert.equal(selected[0].id,refreshed.history.items[2].id);
  assert.deepEqual(queries,[
    "?view=investigation&investigation_id=B&limit=20",
    `?view=investigation&investigation_id=B&limit=20&before=41&snapshot=${head}`,
    "?view=investigation&investigation_id=B&limit=20",
  ]);
});

test("recent pagination refuses mixed directions, wrong scope, overlaps, backwards rows and cursor drift", () => {
  const initial = recentPage(general,[row(20,0,null),row(31,4,null)],42,true);
  const first = readHistoryPage(initial,generation,session,general,2,undefined,"latest");
  assert.throws(()=>historyPath(session,general,2,first,"oldest"));
  assert.throws(()=>readHistoryPage(initial,generation,session,general,2));
  assert.throws(()=>readHistoryPage({...initial,items:[row(31,4,null),row(20,0,null)]},generation,session,general,2,undefined,"latest"));
  const older = recentPage(general,[row(6,0,null)],12);
  for (const change of [{generation:"other"},{session_id:"other"},{view:"legacy"},{investigation_id:"B"},{snapshot:newer},
    {previous_cursor:42},{previous_cursor:45},{previous_cursor:0},{next_cursor:4,previous_cursor:undefined},
    {items:[row(20,0,null)]},{items:[row(25,4,null)]},{items:[row(6,null,null)]},{items:[row(6,1,"B")]}])
    assert.throws(()=>readHistoryPage({...older,...change},generation,session,general,2,first));
  const empty = recentPage(general,[],0);
  assert.deepEqual(readHistoryPage(empty,generation,session,general,2,undefined,"latest").items,[]);
  assert.throws(()=>readHistoryPage(empty,generation,session,general,2,first));
  const echoed = readHistoryPage({...empty,previous_cursor:42},generation,session,general,2,first);
  assert.deepEqual(echoed.items,first.items);
  assert.equal(echoed.hasMore,false);
});
