// Source-prepared; root must run. Pure contract and transport tests, no daemon/provider.
import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {ConversationJournal, CONVERSATION_PENDING_KEY, conversationCanonical, extendConversationMessages,
  conversationReceiptReference,
  parseConversationPage, parseConversationReceipt, parsePendingConversation, prepareConversationCommand,
  validConversationContent, type ConversationInfo, type ConversationCommand, type ConversationReceipt} from "./rustConversation.ts";
import {RustConversationClient, type ConversationFetch, type ConversationLock} from "./rustConversationApi.ts";

const base: ConversationInfo = {generation: "fixture-generation", schema_version: 15, sequence: 10, head: "a".repeat(64)};
const ids = {command: "command-fixture", message: "message-fixture"};
const directLock: ConversationLock = async operation => operation();
const signal = () => new AbortController().signal;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {status, headers: {"Content-Type": "application/json"}});
function memory() {
  const values = new Map<string, string>();
  return {values, getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => {values.set(key, value);}, removeItem: (key: string) => {values.delete(key);}};
}
function fixture() {
  const storage = memory(), journal = new ConversationJournal(storage), calls: Array<{path: string; method: string}> = [];
  let info = {...base}, receipt: ConversationReceipt | null = null, command: ConversationCommand | null = null;
  let mode: "normal" | "lost" | "conflict" | "missing-entity" | "untyped-conflict" | "missing-receipt" = "normal";
  const transport: ConversationFetch = async (path, init) => {
    calls.push({path, method: String(init.method)});
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer fixture-memory-only");
    assert.equal(init.credentials, "omit"); assert.equal(init.redirect, "error");
    if (path === "/v2/info") return json(info);
    if (path === "/v2/commands") {
      const saved = await journal.read(); assert.ok(saved, "exact pending intent precedes POST");
      assert.equal(saved.requestJson, init.body); command = JSON.parse(String(init.body));
      if (mode === "conflict") return json({error: "conflict", message: "expected head changed"}, 409);
      if (mode === "untyped-conflict") return json({message: "proxy"}, 409);
      receipt = {command_id: saved.command.command_id, request_hash: saved.requestHash, sequence: info.sequence + 1, head: "b".repeat(64),
        outcome: {entity_key: saved.command.type === "session.create" ? `session:${saved.command.payload.session_id}` : `message:${saved.command.payload.message_id}`,
          version: 1, ...(saved.command.type === "message.append" ? {session_version: saved.sessionVersion + 1} : {})}};
      info = {...info, sequence: receipt.sequence, head: receipt.head};
      if (mode === "lost") throw new TypeError("connection lost after commit");
      return json(receipt);
    }
    if (path.startsWith("/v2/receipts/")) return receipt && mode !== "missing-receipt" ? json(receipt) : json({error: "not_found"}, 404);
    if (path.startsWith("/v2/entities/")) {
      if (mode === "missing-entity") return json({error: "not_found"}, 404);
      const key = decodeURIComponent(path.slice("/v2/entities/".length)), p = command!.payload;
      if (key.startsWith("session:")) return json({key, kind: "session", version: receipt!.outcome.session_version ?? 1, data: {session_id: p.session_id}});
      return json({key, kind: "message", version: 1, data: {...p, insertion_session_version: receipt!.outcome.session_version}});
    }
    throw new Error(`Unexpected fixture route ${path}`);
  };
  return {storage, journal, calls, transport, client: new RustConversationClient("fixture-memory-only", transport),
    setMode: (value: typeof mode) => {mode = value;}, setInfo: (value: ConversationInfo) => {info = value;}};
}

test("another operator can check a lost acknowledgement without the original journal or a write", async () => {
  const f = fixture();
  f.setMode("lost");
  const written = await f.client.submit(f.journal, base, {id: "owner", version: 4}, "Private message", signal(), directLock);
  assert.equal(written.kind, "unresolved");
  const pending = await f.journal.read();
  assert.ok(pending);
  const reference = conversationReceiptReference(pending);
  assert.ok(!reference.includes("Private message"));
  assert.ok(!reference.includes("payload"));
  const second = new RustConversationClient("fixture-memory-only", f.transport);
  f.calls.length = 0;
  assert.deepEqual(await second.inspectReceiptReference(reference, signal()),
    {kind: "found", commandId: pending.command.command_id, sequence: 11});
  assert.deepEqual(f.calls, [
    {path: "/v2/info", method: "GET"}, {path: `/v2/receipts/${pending.command.command_id}`, method: "GET"},
    {path: "/v2/info", method: "GET"},
  ]);
  assert.deepEqual(await f.journal.read(), pending);
  await assert.rejects(second.inspectReceiptReference(reference.replace(pending.requestHash, "0".repeat(64)), signal()), /does not match/);
  f.setMode("missing-receipt");
  assert.deepEqual(await second.inspectReceiptReference(reference, signal()), {kind: "unresolved"});
  f.setInfo({...base, generation: "different"});
  f.calls.length = 0;
  await assert.rejects(second.inspectReceiptReference(reference, signal()), /identity changed/);
  assert.deepEqual(f.calls, [{path: "/v2/info", method: "GET"}]);
  await assert.rejects(second.inspectReceiptReference(pending.requestJson, signal()), /valid 1sesh receipt reference/);
  assert.equal(f.calls.length, 1);
});

test("six-field canonical request and exact UTF-8 binding match the Rust command subset", async () => {
  const pending = await prepareConversationCommand(base, {id: "owner", version: 4}, "Line\nλ\t\"é🧪", ids);
  const canonical = '{"command_id":"command-fixture","expected_head":"' + base.head + '","payload":{"content":"Line\\nλ\\t\\\"é🧪","message_id":"message-fixture","session_id":"owner"},"preconditions":{"message:message-fixture":0,"session:owner":4},"schema_version":2,"type":"message.append"}';
  assert.equal(pending.requestJson, canonical);
  assert.equal(pending.requestHash, createHash("sha256").update(canonical).digest("hex"));
  assert.deepEqual(await parsePendingConversation(JSON.stringify(pending)), pending);
  assert.equal(conversationCanonical({z: 1, a: {b: false}}), '{"a":{"b":false},"z":1}');
  assert.equal(validConversationContent("é".repeat(32768)), true);
  assert.equal(validConversationContent("é".repeat(32769)), false);
  assert.equal(validConversationContent("\ud800"), false);
  await assert.rejects(() => prepareConversationCommand(base, "wrong:session", undefined, ids));
});

test("changed request binding or unsupported versions fail closed", async () => {
  const pending = await prepareConversationCommand(base, {id: "owner", version: 4}, "retained", ids);
  await assert.rejects(() => parsePendingConversation(JSON.stringify({...pending, requestHash: "f".repeat(64)})));
  const receipt = {command_id: ids.command, request_hash: pending.requestHash, sequence: 11, head: "b".repeat(64),
    outcome: {entity_key: `message:${ids.message}`, version: 1, session_version: 5}};
  assert.deepEqual(parseConversationReceipt(receipt, pending), receipt);
  for (const bad of [{...receipt, request_hash: "f".repeat(64)}, {...receipt, command_id: "other"}, {...receipt, sequence: 12},
    {...receipt, outcome: {...receipt.outcome, session_version: 6}}, {...receipt, outcome: {...receipt.outcome, entity_key: "message:other"}}]) {
    assert.throws(() => parseConversationReceipt(bad, pending));
  }
});

test("pagination uses retained order and cursor, rejecting duplicates and cross-session rows", () => {
  const row = (id: string, position: number) => ({key: `message:${id}`, kind: "message", version: 1,
    data: {session_id: "owner", message_id: id, content: id, insertion_session_version: position}});
  const first = parseConversationPage({items: [row("z", 2), row("a", 3)], next_cursor: 9, has_more: true}, "owner", 0, 2);
  const second = parseConversationPage({items: [row("b", 4)], next_cursor: 15, has_more: false}, "owner", first.nextCursor, 2);
  assert.deepEqual(extendConversationMessages(first.items, second.items).map(item => item.id), ["z", "a", "b"]);
  assert.throws(() => extendConversationMessages(first.items, first.items));
  assert.throws(() => parseConversationPage({items: [row("a", 3), row("z", 2)], next_cursor: 9, has_more: false}, "owner", 0));
  assert.throws(() => parseConversationPage({items: [row("a", 3)], next_cursor: 9, has_more: false}, "foreign", 0));
  assert.throws(() => parseConversationPage({items: [], next_cursor: 100, has_more: false}, "owner", 9));
});

test("one append persists before send, verifies receipt and target, and retains no credential", async () => {
  const f = fixture();
  const result = await f.client.submit(f.journal, base, {id: "owner", version: 4}, "Exact message", signal(), directLock);
  assert.equal(result.kind, "committed"); assert.equal(await f.journal.read(), null);
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
  assert.equal([...f.storage.values.values()].some(value => value.includes("fixture-memory-only")), false);
});

test("lost response survives a fresh journal/client and resolves using GET only", async () => {
  const f = fixture(); f.setMode("lost");
  const result = await f.client.submit(f.journal, base, {id: "owner", version: 4}, "Keep exactly once", signal(), directLock);
  assert.equal(result.kind, "unresolved"); const saved = f.storage.getItem(CONVERSATION_PENDING_KEY); assert.ok(saved);
  await assert.rejects(() => f.client.submit(f.journal, base, {id: "other", version: 1}, "replacement", signal(), directLock));
  const boundary = f.calls.length;
  const recovered = await f.client.resolve(new ConversationJournal(f.storage), base, signal(), directLock);
  assert.equal(recovered.kind, "committed"); assert.equal(await f.journal.read(), null);
  assert.ok(f.calls.slice(boundary).every(call => call.method === "GET"));
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

test("missing receipt and generation changes preserve original command without POST", async () => {
  const f = fixture(); f.setMode("lost");
  await f.client.submit(f.journal, base, "owner", undefined, signal(), directLock);
  const original = f.storage.getItem(CONVERSATION_PENDING_KEY); f.setMode("missing-receipt");
  const result = await f.client.resolve(f.journal, base, signal(), directLock);
  assert.equal(result.kind, "unresolved"); assert.ok(result.kind === "unresolved" && result.notFound);
  assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), original);
  f.setInfo({...base, generation: "replacement-generation"});
  await assert.rejects(() => f.client.resolve(f.journal, base, signal(), directLock));
  assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), original);
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});

test("definite rejection requires acknowledgement; a post-commit entity 404 stays uncertain", async () => {
  const f = fixture(); f.setMode("conflict");
  const result = await f.client.submit(f.journal, base, "owner", undefined, signal(), directLock);
  assert.equal(result.kind, "rejected"); assert.ok((await f.journal.read())?.rejection);
  await assert.rejects(() => f.client.submit(f.journal, base, "owner", undefined, signal(), directLock));
  await f.client.acknowledgeRejection(f.journal, base, signal(), directLock);
  assert.equal(await f.journal.read(), null); assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
  const g = fixture(); g.setMode("missing-entity");
  const incomplete = await g.client.submit(g.journal, base, "owner", undefined, signal(), directLock);
  assert.equal(incomplete.kind, "unresolved"); assert.equal((await g.journal.read())?.rejection, undefined);
  const h = fixture(); h.setMode("untyped-conflict");
  assert.equal((await h.client.submit(h.journal, base, "owner", undefined, signal(), directLock)).kind, "unresolved");
});

test("storage failure and changed generation prevent POST; a rejected lock prevents any request", async () => {
  const f = fixture(); f.storage.setItem = () => {throw new Error("storage full");};
  await assert.rejects(() => f.client.submit(f.journal, base, "owner", undefined, signal(), directLock));
  assert.ok(f.calls.every(call => call.method === "GET"));
  const g = fixture(); g.setInfo({...base, generation: "foreign"});
  await assert.rejects(() => g.client.submit(g.journal, base, "owner", undefined, signal(), directLock));
  assert.ok(g.calls.every(call => call.method === "GET"));
  const h = fixture();
  await assert.rejects(() => h.client.submit(h.journal, base, "owner", undefined, signal(), async () => {throw new Error("lock held");}));
  assert.equal(h.calls.length, 0);
});

// Catch the browser-only illegal-receiver failure even when other tests inject arrow transports.
test("default transport calls global fetch with its native global receiver", async () => {
  const original = globalThis.fetch;
  let calls = 0;
  try {
    globalThis.fetch = async function (this: typeof globalThis, input: string | URL | Request, init?: RequestInit) {
      assert.equal(this, globalThis, "Native fetch must receive the global object");
      assert.equal(input, "/v2/info"); assert.equal(init?.method, "GET"); calls += 1;
      return json(base);
    };
    const client = new RustConversationClient("fixture-memory-only");
    assert.deepEqual(await client.info(signal()), base); assert.equal(calls, 1);
  } finally { globalThis.fetch = original; }
});


test("stalled send and stalled response body release the lock and preserve the exact command without resend", {timeout: 2000}, async () => {
  for (const stalled of ["send", "body"] as const) {
    const f = fixture(); let held = false, postCount = 0, beforeSend: string | null = null, bodyCancelled = false;
    const lock: ConversationLock = async operation => {
      assert.equal(held, false); held = true;
      try { return await operation(); } finally { held = false; }
    };
    const transport: ConversationFetch = async (path, init) => {
      if (init.method !== "POST") return f.transport(path, init);
      postCount += 1; beforeSend = f.storage.getItem(CONVERSATION_PENDING_KEY); assert.ok(beforeSend);
      if (stalled === "send") return new Promise<Response>(() => {}); // Deliberately ignores AbortSignal.
      await f.transport(path, init); // Real fixture commit; only its response body stalls.
      return new Response(new ReadableStream({
        start(controller) { controller.enqueue(new TextEncoder().encode('{"command_id":')); },
        cancel() { bodyCancelled = true; },
      }), {headers: {"Content-Type": "application/json"}});
    };
    const client = new RustConversationClient("fixture-memory-only", transport, 25);
    const outcome = await client.submit(f.journal, base, {id: "owner", version: 4}, "Preserve through timeout", signal(), lock);
    assert.equal(outcome.kind, "unresolved");
    assert.ok(outcome.kind === "unresolved" && outcome.message.includes("did not finish"));
    assert.equal(held, false); assert.equal(postCount, 1);
    assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), beforeSend);
    const recovered = await client.resolve(f.journal, base, signal(), lock);
    assert.equal(held, false); assert.equal(postCount, 1, "Recovery must not resend");
    if (stalled === "send") {
      assert.equal(recovered.kind, "unresolved"); assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), beforeSend);
    } else {
      assert.equal(bodyCancelled, true); assert.equal(recovered.kind, "committed"); assert.equal(await f.journal.read(), null);
    }
  }
});

test("an existing receipt with a missing retained target is unresolved, not a missing receipt", async () => {
  const f = fixture(); f.setMode("lost");
  await f.client.submit(f.journal, base, {id: "owner", version: 4}, "Receipt exists", signal(), directLock);
  const original = f.storage.getItem(CONVERSATION_PENDING_KEY); f.setMode("missing-entity");
  const boundary = f.calls.length, result = await f.client.resolve(f.journal, base, signal(), directLock);
  assert.equal(result.kind, "unresolved");
  assert.ok(result.kind === "unresolved" && result.notFound === undefined && result.message.startsWith("The receipt was found"));
  assert.equal(f.storage.getItem(CONVERSATION_PENDING_KEY), original);
  assert.ok(f.calls.slice(boundary).every(call => call.method === "GET"));
  assert.equal(f.calls.filter(call => call.method === "POST").length, 1);
});
