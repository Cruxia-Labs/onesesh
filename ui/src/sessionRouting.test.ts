import test from "node:test";
import assert from "node:assert/strict";
import {ConversationJournal, parseConversationMessage, parseSessionFocus, conversationSha, type ConversationInvestigation,
  type ConversationCommand, type ConversationReceipt} from "./rustConversation.ts";
import {RustConversationClient, type ConversationFetch, type ConversationLock} from "./rustConversationApi.ts";

const base = {generation:"generated",schema_version:22,sequence:10,head:"a".repeat(64)};
const target: ConversationInvestigation = {id:"B",session:"human",version:1,mode:"exploration",question:"Question B"};
const lock: ConversationLock = job => job(), signal = () => new AbortController().signal;
function json(value: unknown, status = 200, focusHeader?: string) {
  return new Response(JSON.stringify(value), {status, headers:{"Content-Type":"application/json", ...(focusHeader ? {"X-1sesh-Session-Focus":focusHeader} : {})}});
}
function service(advertised = true) {
  const values = new Map<string,string>();
  const storage = {getItem:(key: string) => values.get(key) ?? null, setItem:(key: string,v: string) => {values.set(key,v);}, removeItem:(key: string) => {values.delete(key);}};
  let info = {...base}, version = 4, focusVersion = 0, destination: string | null = null, origin: unknown = null;
  let lose = false, mismatch = false;
  const receipts = new Map<string,ConversationReceipt>(), rows = new Map<string,unknown>(), calls: string[] = [];
  const transport: ConversationFetch = async (path,init) => {
    calls.push(init.method+" "+decodeURIComponent(path));
    if (path === "/v2/info") return json(info);
    if (decodeURIComponent(path) === "/v2/entities/session:human") return json({kind:"session",key:"session:human",version,data:{session_id:"human"}});
    if (path.startsWith("/v2/sessions/human/messages?")) return json({items:[...rows.values()],next_cursor:rows.size ? info.sequence : 0, has_more:false},
      200,advertised ? (focusVersion ? "1" : "unset") : undefined);
    if (path === "/v2/sessions/human/focus") return json({schema:"session-focus/1",session_id:"human",investigation_id:destination,version:focusVersion,origin});
    if (path.startsWith("/v2/receipts/")) return json(receipts.get(path.split("/").at(-1)!));
    if (decodeURIComponent(path).startsWith("/v2/entities/message:")) return json(rows.get(decodeURIComponent(path).split(":").at(-1)!));
    assert.equal(path,"/v2/commands");
    const body = String(init.body), command = JSON.parse(body) as ConversationCommand;
    const oldFocus = command.preconditions["session_focus:human"];
    if (oldFocus !== undefined && oldFocus !== focusVersion) return json({error:"conflict"},409);
    const request_hash = await conversationSha(body), head = await conversationSha(info.head + request_hash);
    info = {...info,sequence:info.sequence+1,head};
    let outcome: ConversationReceipt["outcome"];
    if (command.type === "session.set_focus") {
      const previous = destination; destination = command.payload.investigation_id; focusVersion++;
      origin = {command_id:command.command_id,request_hash,sequence:info.sequence,head};
      outcome = {entity_key:"session_focus:human",version:focusVersion,session_id:"human",investigation_id:destination,previous_investigation_id:previous};
    } else {
      assert.equal(command.type,"message.append");
      const p = command.payload, id = p.message_id;
      const routing = p.routing_focus_version === undefined ? {} : {routing_focus_version:focusVersion,routing_investigation_id:destination};
      const key = "message:"+id;
      outcome = {entity_key:key,version:1,session_version:++version,...routing};
      rows.set(id,{key,kind:"message",version:1,data:{message_id:id,session_id:p.session_id,content:p.content,insertion_session_version:version,...routing,
        ...(mismatch ? {routing_investigation_id:"wrong"} : {})}});
    }
    const receipt = {command_id:command.command_id,request_hash,sequence:info.sequence,head,outcome};
    receipts.set(command.command_id,receipt);
    if (lose) {lose=false; throw new TypeError("saved reply lost");}
    return json(receipt);
  };
  const client = () => new RustConversationClient("generated",transport), journal = () => new ConversationJournal(storage);
  return {client,journal,calls,loseNext:() => {lose=true;}, mismatchNext:() => {mismatch=true;}};
}
test("browsing is read-only, explicit focus persists, and cleared routing is distinct from a legacy message",async () => {
  const f = service(), a = f.client(), open = () => f.client().readSession(base,"human",0,signal());
  const initial = await open(); assert.equal(initial.session.focus?.version,0);
  assert.ok(f.calls.every(s => s.startsWith("GET ") && !s.endsWith("/focus")));
  assert.equal((await a.submit(f.journal(),base,initial.session,"First general note",signal(),lock)).kind,"committed");
  const observed = await open();
  assert.deepEqual(observed.page.items[0].routing,{version:0,investigation:null});
  assert.equal((await a.setFocus(f.journal(),base,observed.session,target,signal(),lock)).kind,"committed");
  const second = await open();
  assert.equal(second.session.version,observed.session.version); assert.equal(second.session.focus?.investigation,"B");
  assert.equal((await a.submit(f.journal(),base,second.session,"For B",signal(),lock)).kind,"committed");
  const stored = await open();
  assert.deepEqual(stored.page.items[1].routing,{version:1,investigation:"B"});
  assert.equal((await a.setFocus(f.journal(),base,stored.session,null,signal(),lock)).kind,"committed");
  const cleared = await open();
  assert.equal((await a.submit(f.journal(),base,cleared.session,"General",signal(),lock)).kind,"committed");
  assert.deepEqual((await open()).page.items.map(m => m.routing),[{version:0,investigation:null},{version:1,investigation:"B"},{version:2,investigation:null}]);
  const legacy = service(false), old = await legacy.client().readSession(base,"human",0,signal());
  assert.equal(old.session.focus,undefined); assert.ok(!legacy.calls.some(s => s.endsWith("/focus")));
  assert.equal((await legacy.client().submit(legacy.journal(),base,old.session,"Legacy",signal(),lock)).kind,"committed");
  assert.equal((await legacy.client().readSession(base,"human",0,signal())).page.items[0].routing,undefined);
});
test("lost focus reply resolves without resend even after a newer focus, stale composer cannot redirect the draft",async () => {
  const f = service(), client = f.client(), open = () => f.client().readSession(base,"human",0,signal());
  const first = await open(); f.loseNext();
  assert.equal((await client.setFocus(f.journal(),base,first.session,target,signal(),lock)).kind,"unresolved");
  // A second browser has independent journal storage and observes the current server focus.
  const separate = new Map<string,string>();
  const journal = new ConversationJournal({getItem:k=>separate.get(k)??null,setItem:(k,v)=>{separate.set(k,v);},removeItem:k=>{separate.delete(k);}});
  const b = await open();
  assert.equal((await client.setFocus(journal,base,b.session,null,signal(),lock)).kind,"committed");
  const writes = () => f.calls.filter(s => s.startsWith("POST ")).length;
  const before = writes(), recovered = await f.client().resolve(f.journal(),base,signal(),lock);
  assert.equal(recovered.kind,"committed"); assert.ok(recovered.kind==="committed" && recovered.focus?.version===2 && recovered.focus.investigation===null);
  assert.equal(writes(),before);
  const stale = await client.submit(f.journal(),base,b.session,"B draft",signal(),lock);
  assert.equal(stale.kind,"rejected"); assert.ok(!(await open()).page.items.length);
});
test("mismatched routed result keeps journal for read-only recovery; incomplete routing fields are rejected",async () => {
  const f = service(), client = f.client(), open = () => client.readSession(base,"human",0,signal());
  await client.setFocus(f.journal(),base,(await open()).session,target,signal(),lock);
  const b = await open(); f.mismatchNext();
  assert.equal((await client.submit(f.journal(),base,b.session,"Expected B",signal(),lock)).kind,"unresolved");
  assert.equal((await f.journal().read())?.routingInvestigation,"B");
  const n = f.calls.length; assert.equal((await f.client().resolve(f.journal(),base,signal(),lock)).kind,"unresolved");
  assert.ok(f.calls.slice(n).every(s => s.startsWith("GET ")));
  const data = {session_id:"human",content:"historical",insertion_session_version:2,message_id:"m"};
  const parse = (extra: object) => parseConversationMessage({key:"message:m",kind:"message",version:1,data:{...data,...extra}},"human");
  assert.equal(parse({}).routing,undefined);
  assert.throws(() => parse({routing_investigation_id:null})); assert.throws(() => parse({routing_focus_version:3}));
  assert.throws(() => parse({routing_focus_version:0,routing_investigation_id:"B"}));
  assert.throws(() => parseSessionFocus({schema:"session-focus/1",session_id:"other",investigation_id:null,version:0,origin:null},"human"));
});
