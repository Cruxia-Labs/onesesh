import test from "node:test";
import assert from "node:assert/strict";
import {ConversationJournal, conversationBytes, conversationSha, validTopicLabel, type ConversationMessage} from "./rustConversation.ts";
import {RustConversationClient, type ConversationFetch, type ConversationLock} from "./rustConversationApi.ts";
import {parseMessageTopic, checkEarlierTopic, topicSwatch} from "./messageTopic.ts";

const info = {generation:"generated",schema_version:22,sequence:11,head:"a".repeat(64)};
const message: ConversationMessage = {id:"msg",session:"session",version:1,insertionVersion:2,content:"Original é scientific question"};
const session = {id:message.session,version:2,messageTopics:true}, signal = new AbortController().signal;
const sourceOrigin = {command_id:"append",request_hash:"2".repeat(64),head:"3".repeat(64),sequence:10};
const lock: ConversationLock = f => f();
test("swatches follow the retained label across messages, corrections and Unicode spellings", () => {
  const markers = [{id:"first",label:"Prediction"},{id:"second",label:"Prediction"}];
  assert.deepEqual(markers.map(m => topicSwatch(m.label)),[0,0]);
  markers[0].label = "Correction";
  assert.deepEqual(markers.map(m => topicSwatch(m.label)),[1,0]);
  assert.equal(topicSwatch("e\u0301"),topicSwatch("é"));
  assert.equal(topicSwatch("猫"),3);
  // The text remains the identifier even when different labels share a colour.
  assert.equal(topicSwatch("Correction"),topicSwatch("🧪"));
});
async function blank() {
  return {schema:"message-topic/1",generation:info.generation,session_id:message.session,message_id:message.id,
    source:{insertion_session_version:2,entity_version:1,text_sha256:await conversationSha(message.content),text_bytes:conversationBytes(message.content),origin:sourceOrigin},
    status:"not_supplied",author:null,label:null,version:0,origin:null,previous_command_id:null,director_availability:"unavailable"};
}
test("topic reads require the retained UTF-8 original and owner attribution",async () => {
  const raw = await blank(), read = (value:unknown) => parseMessageTopic(value,info.generation,message);
  assert.equal((await read(raw)).status,"not_supplied");
  for (const changed of [{...raw,message_id:"other"},{...raw,source:{...raw.source,text_bytes:message.content.length}},
    {...raw,source:{...raw.source,text_sha256:"9".repeat(64)}},{...raw,author:"director"},{...raw,generation:"other"},
    {...raw,source:{...raw.source,insertion_session_version:3}}]) await assert.rejects(read(changed));
  assert.equal(validTopicLabel("é".repeat(80)),true);
  for (const invalid of ["é".repeat(81)," label","bad\u200btext","\uD800"]) assert.equal(validTopicLabel(invalid),false);
});
test("old receipt is recoverable after a later correction; browsing and recovery only read",async () => {
  const raw = await blank(), calls:string[]=[], records = new Map<string,Record<string,unknown>>(), receipts = new Map<string,unknown>();
  const saved = new Map<string,string>(), journal = new ConversationJournal({getItem:k=>saved.get(k)??null,setItem:(k,v)=>{saved.set(k,v);},removeItem:k=>{saved.delete(k);}});
  let tip = {...info}, current:Record<string,unknown> = raw, drop = true;
  const send:ConversationFetch = async (path,init) => {
    calls.push(init.method+" "+path);
    assert.match(String((init.headers as Record<string,string>).Authorization),/^Bearer /);
    const u = new URL(path,"http://localhost"), route=decodeURIComponent(u.pathname);
    const json = (v:unknown) => new Response(JSON.stringify(v),{headers:{"Content-Type":"application/json"}});
    if (route === "/v2/info") return json(tip);
    if (route === "/v2/entities/session:session") return json({key:"session:session",kind:"session",version:2,data:{session_id:"session"}});
    if (route === "/v2/entities/message:msg") return json({key:"message:msg",kind:"message",version:1,data:{
      session_id:"session",message_id:"msg",insertion_session_version:2,content:message.content}});
    if (route === "/v2/sessions/session/messages/msg/topic") return json(u.searchParams.has("command_id")?records.get(u.searchParams.get("command_id")!):current);
    if (route.startsWith("/v2/receipts/")) return json(receipts.get(route.split("/").at(-1)!));
    assert.equal(route,"/v2/commands"); assert.equal(init.method,"POST");
    const body=String(init.body), cmd=JSON.parse(body), request_hash=await conversationSha(body);
    assert.equal(cmd.type,"message.set_topic"); assert.equal(cmd.preconditions["message_topic:msg"],current.version);
    const previous_command_id=(current.origin as {command_id:string}|null)?.command_id ?? null, version=Number(current.version)+1;
    tip={...tip,sequence:tip.sequence+1,head:await conversationSha(tip.head+request_hash)};
    const origin={request_hash,head:tip.head,sequence:tip.sequence,command_id:cmd.command_id};
    const status=cmd.payload.label===null?"dismissed":"active";
    current={...raw,label:cmd.payload.label,previous_command_id,version,origin,status,author:"owner"}; records.set(cmd.command_id,current);
    const outcome={entity_key:"message_topic:msg",version,message_id:"msg",session_id:"session",author:"owner",label:cmd.payload.label,
      status,previous_command_id,source_sha256:raw.source.text_sha256,source_bytes:raw.source.text_bytes};
    const receipt={...origin,outcome}; receipts.set(cmd.command_id,receipt);
    if(drop){drop=false;throw new Error("reply lost");}
    return json(receipt);
  };
  const client=new RustConversationClient("generated-owner",send), read=()=>client.readMessageTopic(info.generation,message,signal);
  const first=await read(); assert.deepEqual(calls,["GET /v2/sessions/session/messages/msg/topic"]);
  assert.equal((await client.setMessageTopic(journal,info,session,first,"Original label",signal,lock)).kind,"unresolved");
  const pending=await journal.read(); assert.ok(pending);
  const firstVersion=await read();
  const other = new Map<string,string>();
  const otherJournal=new ConversationJournal({getItem:k=>other.get(k)??null,setItem:(k,v)=>{other.set(k,v);},removeItem:k=>{other.delete(k);}});
  assert.equal((await client.setMessageTopic(otherJournal,info,session,firstVersion,"Correction",signal,lock)).kind,"committed");
  const changed=await read(); assert.equal(changed.label,"Correction");
  assert.equal((await client.setMessageTopic(otherJournal,info,session,changed,null,signal,lock)).kind,"committed");
  const dismissed=await read(); checkEarlierTopic(dismissed,changed);
  assert.throws(()=>checkEarlierTopic(dismissed,firstVersion));
  const before = calls.length, recovered=await new RustConversationClient("generated-owner",send).resolve(journal,info,signal,lock);
  assert.equal(recovered.kind,"committed"); assert.equal(await journal.read(),null);
  assert.ok(calls.slice(before).every(call=>call.startsWith("GET ")));
  assert.ok(calls.includes("GET /v2/sessions/session/messages/msg/topic?command_id="+pending.command.command_id));
  await assert.rejects(client.setMessageTopic(journal,info,session,firstVersion,"Stale edit",signal,lock));
  assert.equal(await journal.read(),null); assert.equal(calls.filter(call=>call.startsWith("POST ")).length,3);
});
