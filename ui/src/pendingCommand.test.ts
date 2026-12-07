import assert from "node:assert/strict";
import test from "node:test";
import { PendingCommandStore } from "./pendingCommand.ts";
import { prepareCommand } from "./commands.ts";

function storage() {
  const items = new Map<string, string>();
  return { getItem: (k: string) => items.get(k) ?? null,
    setItem: (k: string, v: string) => { items.set(k, v); }, removeItem: (k: string) => { items.delete(k); } };
}
const id = "a".repeat(64);
const command = prepareCommand("create_question", { text: "test" }, "b".repeat(64), "retained");

test("UTF-8 envelope bound rejects multibyte overflow before persistence", () => {
  const store = new PendingCommandStore(storage(), id);
  const large = prepareCommand("propose_experiment", { specification: { text: "🧪".repeat(262200) } }, "b".repeat(64));
  assert.ok(JSON.stringify(large).length < 1024 * 1024);
  assert.throws(() => store.stage(large), /HTTP byte bound/);
  assert.equal(store.read(), null);
});

test("reload preserves exact pending envelope and blocks replacement", () => {
  const s = storage(); new PendingCommandStore(s, id).stage(command);
  const restored = new PendingCommandStore(s, id);
  assert.deepEqual(restored.read()?.command, command);
  assert.throws(() => restored.stage(command), /Reconcile/);
  assert.equal(new PendingCommandStore(s, "c".repeat(64)).read(), null);
});
test("unreadable stored state cannot silently become empty", () => {
  const s = storage(); const store = new PendingCommandStore(s, id);
  s.setItem(store.key, "broken");
  assert.throws(() => store.read()); assert.throws(() => store.stage(command));
  assert.equal(s.getItem(store.key), "broken");
});
test("storage failure prevents staging", () => {
  const s = storage(); s.setItem = () => { throw new Error("quota"); };
  assert.throws(() => new PendingCommandStore(s, id).stage(command), /quota/);
});
test("absence or malformed receipt never clears pending command", () => {
  const s = storage(); const store = new PendingCommandStore(s, id); store.stage(command);
  assert.throws(() => store.clearCommitted("retained", {status: "not_observed"}));
  assert.deepEqual(store.read()?.command, command);
  const receipt = { command_id: "retained", coordinator_id: id, status: "committed", read_only: true,
    resend_authorized: false, committed_head: "d".repeat(64), request_hash: "e".repeat(64) };
  assert.throws(() => store.clearCommitted("retained", { ...receipt, coordinator_id: "f".repeat(64) }));
  assert.deepEqual(store.read()?.command, command);
  store.clearCommitted("retained", { command_id: "retained", coordinator_id: id, status: "committed", read_only: true,
    resend_authorized: false, committed_head: "d".repeat(64), request_hash: "e".repeat(64) });
  assert.equal(store.read(), null);
});
