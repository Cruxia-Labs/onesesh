import assert from "node:assert/strict";
import test from "node:test";
import { CommandLedger } from "./commands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";
import { DurableCommands, type Exclusive } from "./durableCommands.ts";

const coordinator = "c".repeat(64), head = "a".repeat(64);
function setup() {
  const values = new Map<string,string>();
  const storage = {getItem: (k:string)=>values.get(k)??null,
    setItem:(k:string,v:string)=>{values.set(k,v);},removeItem:(k:string)=>{values.delete(k);}};
  const ledger = new CommandLedger(); ledger.prepare("create_question", {text:"test"}, head);
  const store = new PendingCommandStore(storage, coordinator);
  const exclusive: Exclusive = async (_name, action) => action();
  return {ledger,store,flow:new DurableCommands(ledger,store,exclusive),values,exclusive};
}
test("persistence precedes sending; reload does not resend", async () => {
  const {flow,store,exclusive} = setup(); const original=globalThis.fetch; let calls=0;
  globalThis.fetch = async () => {calls++; assert.ok(store.read()); throw new Error("lost");};
  try {
    assert.equal((await flow.send("token",head)).phase,"uncertain");
    const reload=new DurableCommands(new CommandLedger(),store,exclusive);
    assert.equal(reload.restore().phase,"uncertain");
    assert.equal((await reload.send("token",head)).phase,"uncertain");
    assert.equal(calls,1);
  } finally {globalThis.fetch=original;}
});
test("receipt query clears only matching committed evidence", async () => {
  const {flow,ledger,store}=setup(); const original=globalThis.fetch;
  assert.equal(ledger.state.phase,"review"); if(ledger.state.phase!=="review") return;
  store.stage(ledger.state.command); const command=ledger.state.command;
  globalThis.fetch=async (path,init)=>{
    assert.equal(path,"/api/command-receipts"); assert.deepEqual(JSON.parse(String(init?.body)),command);
    return Response.json({coordinator_id:coordinator, command_id:command.command_id, status:"committed",
      read_only:true,resend_authorized:false,request_hash:"d".repeat(64),committed_head:"e".repeat(64)});
  };
  try {assert.equal((await flow.reconcile("token")).phase,"committed");assert.equal(store.read(),null);}
  finally {globalThis.fetch=original;}
});
test("absent and wrong-lab responses keep pending state", async () => {
  const {flow,ledger,store}=setup(); const original=globalThis.fetch;
  if(ledger.state.phase!=="review") throw new Error("fixture");store.stage(ledger.state.command);
  const id=ledger.state.command.command_id;
  try {
    globalThis.fetch=async()=>Response.json({coordinator_id:coordinator,command_id:id,status:"not_observed",read_only:true,resend_authorized:false});
    assert.equal((await flow.reconcile("token")).phase,"uncertain"); assert.ok(store.read());
    globalThis.fetch=async()=>Response.json({coordinator_id:"f".repeat(64),command_id:id,status:"committed",read_only:true,resend_authorized:false});
    await assert.rejects(flow.reconcile("token"));assert.ok(store.read());
  } finally {globalThis.fetch=original;}
});
test("serialized browser clients cannot replace an uncertain send", async () => {
  const {ledger,store}=setup(); const original=globalThis.fetch;
  let tail: Promise<unknown> = Promise.resolve(); let sends=0;
  const exclusive: Exclusive = (_name, action) => {
    const next=tail.then(action); tail=next.catch(()=>undefined); return next;
  };
  const second=new CommandLedger();second.prepare("create_question",{text:"second"},head);
  globalThis.fetch=async()=>{sends++;throw new Error("uncertain remote acceptance");};
  try {
    const outcomes=await Promise.all([
      new DurableCommands(ledger,store,exclusive).send("token",head),
      new DurableCommands(second,store,exclusive).send("token",head),
    ]);
    assert.equal(sends,1);
    assert.equal(outcomes[0].phase,"uncertain");assert.equal(outcomes[1].phase,"uncertain");
    if(outcomes[0].phase!=="idle" && outcomes[1].phase!=="idle")
      assert.equal(outcomes[0].command.command_id,outcomes[1].command.command_id);
  } finally {globalThis.fetch=original;}
});
test("another tab clearing storage requires a new exact receipt, never resend", async () => {
  const {flow,ledger,store,exclusive}=setup(); const original=globalThis.fetch;
  if(ledger.state.phase!=="review") throw new Error("fixture");
  const command=ledger.state.command; let sends=0,reads=0;
  globalThis.fetch=async(path)=>{
    if(path==="/api/commands"){sends++;throw new Error("lost");}
    reads++;
    return Response.json({coordinator_id:coordinator,command_id:command.command_id,
      status:"committed",read_only:true,resend_authorized:false,
      request_hash:"d".repeat(64),committed_head:"e".repeat(64)});
  };
  try {
    await flow.send("token",head);
    const other=new DurableCommands(new CommandLedger(),store,exclusive);
    other.restore(); await other.reconcile("token");
    assert.equal(store.read(),null);
    assert.equal((await flow.reconcile("token")).phase,"committed");
    assert.equal(sends,1);assert.equal(reads,2);assert.equal(store.read(),null);
  } finally {globalThis.fetch=original;}
});
