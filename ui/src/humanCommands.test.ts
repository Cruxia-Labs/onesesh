import assert from "node:assert/strict";
import test from "node:test";
import { CommandLedger, draftAfterCommand, prepareCommand, validReceipt } from "./commands.ts";
import type { CommandEnvelope } from "./commands.ts";
import { DurableCommands, type Exclusive } from "./durableCommands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";

const head = "a".repeat(64), coordinator = "c".repeat(64), next = "b".repeat(64);
const session = "owner-session";
const commands = [
  prepareCommand("human_start", {}, head, "start"),
  prepareCommand("human_message", { message_id: "message-1", text: "Keep this exact draft.\n", expected_version: 2 }, head, "message"),
  prepareCommand("human_focus", { branch_id: "branch-2", expected_version: 2 }, head, "focus"),
];
function ack(command: CommandEnvelope) {
  return {head: next, session_id: session, version: command.type === "human_start" ? 0 : 3,
    ...(command.type === "human_message" ? {message_id: "message-1", duplicate: false} : {}),
    ...(command.type === "human_focus" ? {focus_branch_id: "branch-2", unchanged: false} : {})};
}
function setup(command: CommandEnvelope) {
  const items = new Map<string, string>();
  const storage = {getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => {items.set(key, value);},
    removeItem: (key: string) => {items.delete(key);}};
  const ledger = new CommandLedger(); ledger.state = {phase: "review", command};
  const store = new PendingCommandStore(storage, coordinator);
  const exclusive: Exclusive = async (_key, action) => action();
  const flow = new DurableCommands(ledger, store, exclusive); flow.humanSessionId = session;
  return {flow, ledger, store, exclusive};
}
for (const command of commands) {
  test(`${command.type} validates acknowledgement session, revision and action identity`, () => {
    const receipt = ack(command);
    assert.equal(validReceipt(command, receipt, session), true);
    assert.equal(validReceipt(command, receipt), false);
    assert.equal(validReceipt(command, {...receipt, session_id: "other-owner"}, session), false);
    assert.equal(validReceipt(command, {...receipt, version: 99}, session), false);
    if (command.type === "human_message")
      assert.equal(validReceipt(command, {...receipt, message_id: "another-message"}, session), false);
    if (command.type === "human_focus") {
      assert.equal(validReceipt(command, {...receipt, focus_branch_id: "branch-1"}, session), false);
      assert.equal(validReceipt(command, {...receipt, focus_branch_id: null}, session), false);
      assert.equal(validReceipt(command, {...receipt, unchanged: true, version: 2}, session), true);
    }
  });
  test(`${command.type} persists before one send and confirms exact receipt query`, async () => {
    const {flow, store} = setup(command); const original = globalThis.fetch; const paths: string[] = [];
    globalThis.fetch = async (path, init) => {
      paths.push(String(path)); assert.deepEqual(JSON.parse(String(init?.body)), command);
      assert.deepEqual(store.read()?.command, command); assert.equal(store.read()?.human_session_id, session);
      return Response.json(path === "/api/commands" ? ack(command) : {
        coordinator_id: coordinator, command_id: command.command_id, status: "committed", read_only: true,
        resend_authorized: false, committed_head: next, request_hash: "d".repeat(64),
      });
    };
    try {
      assert.equal((await flow.send("local-test-token", head)).phase, "committed");
      assert.deepEqual(paths, ["/api/commands", "/api/command-receipts"]); assert.equal(store.read(), null);
    } finally {globalThis.fetch = original;}
  });
}
test("message acknowledgement alone and uncertain reload retain the exact draft and request identity", async () => {
  const command = commands[1], {flow, store, exclusive} = setup(command);
  const original = globalThis.fetch; let sends = 0;
  globalThis.fetch = async (path) => { if (path === "/api/commands") {sends++; return Response.json(ack(command));}
    throw new Error("receipt lookup lost"); };
  try {
    await assert.rejects(flow.send("token", head));
    const draft = String(command.payload.text);
    assert.equal(draftAfterCommand(draft, {phase: "acknowledged", command, receipt: ack(command)}), draft);
    const reload = new DurableCommands(new CommandLedger(), store, exclusive); reload.humanSessionId = session;
    assert.equal(draftAfterCommand(draft, reload.restore()), draft);
    assert.equal((await reload.send("token", head)).phase, "uncertain"); assert.equal(sends, 1);
    assert.deepEqual(store.read()?.command, command);
    globalThis.fetch = async (path, init) => {
      assert.equal(path, "/api/command-receipts"); assert.deepEqual(JSON.parse(String(init?.body)), command);
      return Response.json({coordinator_id: coordinator, command_id: command.command_id, status: "committed",
        read_only: true, resend_authorized: false, committed_head: next, request_hash: "d".repeat(64)});
    };
    const state = await reload.reconcile("token");
    assert.equal(draftAfterCommand(draft, state), "");
    assert.equal(draftAfterCommand("A newer draft", state), "A newer draft");
  } finally {globalThis.fetch = original;}
});
test("pending owner scope survives reload and cannot reconcile under another configured session", async () => {
  const command = commands[2], {store, exclusive} = setup(command);
  assert.throws(() => store.stage(command), /Configured owner session/);
  store.stage(command, session);
  const other = new DurableCommands(new CommandLedger(), store, exclusive); other.humanSessionId = "other-owner";
  const original = globalThis.fetch; let calls = 0;
  globalThis.fetch = async () => {calls++; throw new Error("must not call");};
  try {
    assert.throws(() => other.restore(), /original owner session/);
    await assert.rejects(other.reconcile("token"), /original owner session/);
    await assert.rejects(other.send("token", head), /original owner session/);
    assert.equal(calls, 0); assert.equal(store.read()?.human_session_id, session);
  } finally {globalThis.fetch = original;}
});
test("opposite-focus acknowledgement stays uncertain, retained and never automatically queries or resends", async () => {
  const command = commands[2], {flow, store} = setup(command), original = globalThis.fetch; let calls = 0;
  globalThis.fetch = async () => {calls++; return Response.json({...ack(command), focus_branch_id: "branch-1"});};
  try {
    assert.equal((await flow.send("token", head)).phase, "uncertain");
    assert.equal((await flow.send("token", head)).phase, "uncertain");
    assert.equal(calls, 1); assert.deepEqual(store.read()?.command, command);
  } finally {globalThis.fetch = original;}
});
test("another tab clearing storage cannot rebind the original uncertain owner envelope", async () => {
  const command = commands[1], {flow, store} = setup(command), original = globalThis.fetch;
  let sends = 0;
  globalThis.fetch = async () => {sends++; throw new Error("lost");};
  try {
    await flow.send("token", head);
    store.storage.removeItem(store.key); // Another tab obtained its own authoritative receipt.
    flow.humanSessionId = "different-owner";
    assert.throws(() => flow.restore(), /original owner session/);
    await assert.rejects(flow.reconcile("token"), /original owner session/);
    assert.equal(sends, 1); assert.equal(store.read(), null);
  } finally {globalThis.fetch = original;}
});
test("owner payloads reject unknown authority, stale-shaped versions and invalid text before persistence", () => {
  assert.throws(() => prepareCommand("human_start", {session_id: "supplied-authority"}, head));
  assert.throws(() => prepareCommand("human_focus", {branch_id: "branch", expected_version: -1}, head));
  assert.throws(() => prepareCommand("human_focus", {branch_id: "branch", expected_version: 0, mode: "Execution"}, head));
  assert.throws(() => prepareCommand("human_message", {message_id: "m", text: "x".repeat(65537), expected_version: 0}, head));
  assert.throws(() => prepareCommand("human_message", {message_id: "m", text: "\uD800", expected_version: 0}, head));
});
