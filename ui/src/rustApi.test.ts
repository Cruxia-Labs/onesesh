import assert from "node:assert/strict";
import test from "node:test";
import { getRustInfo, getRustContext, RustReadError, RustReadCoordinator } from "./rustApi.ts";

const info = {schema_version: 15, generation: "generation-one", sequence: 12, head: "a".repeat(64)};
test("reads use fixed same-origin GET routes, in-memory bearer authorization and no cache/cookies/redirects", async () => {
  const original = globalThis.fetch, signal = new AbortController().signal; let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls += 1; assert.equal(url, "/v2/info"); assert.equal(options?.method, "GET");
    assert.deepEqual(options?.headers, {Authorization: "Bearer private-token", Accept: "application/json"});
    assert.equal(options?.credentials, "omit"); assert.equal(options?.cache, "no-store");
    assert.equal(options?.redirect, "error"); assert.equal(options?.signal, signal);
    return Response.json(info);
  };
  try {
    await assert.rejects(getRustInfo("", signal)); assert.equal(calls, 0);
    await assert.rejects(getRustInfo("bad\r\nheader", signal)); assert.equal(calls, 0);
    assert.deepEqual(await getRustInfo("private-token", signal), info); assert.equal(calls, 1);
    await assert.rejects(getRustContext("private-token", "../escaped", info.generation, signal)); assert.equal(calls, 1);
  } finally { globalThis.fetch = original; }
});

test("access denial and corrupt responses reveal no server body and have no cached fallback", async () => {
  const original = globalThis.fetch, signal = new AbortController().signal;
  try {
    for (const status of [401, 403, 404, 409, 500]) {
      globalThis.fetch = async () => new Response("private provider continuation or internal stack", {status});
      await assert.rejects(getRustInfo("token", signal), (error: unknown) => error instanceof RustReadError &&
        error.status === status && !error.message.includes("provider continuation"));
    }
    for (const response of [new Response("<html>private</html>", {headers: {"content-type": "text/html"}}),
      new Response("not JSON", {headers: {"content-type": "application/json"}}),
      new Response("{}", {headers: {"content-type": "application/json", "content-length": String(64 * 1024 * 1024)}}),
      new Response(new Uint8Array([255]), {headers: {"content-type": "application/json"}})]) {
      globalThis.fetch = async () => response; await assert.rejects(getRustInfo("token", signal));
    }
  } finally { globalThis.fetch = original; }
});

test("changed authority generation is rejected before requesting any context body", async () => {
  const original = globalThis.fetch, calls: string[] = [];
  globalThis.fetch = async url => { calls.push(String(url)); return Response.json({...info, generation: "other-generation"}); };
  try {
    await assert.rejects(getRustContext("token", "context-one", info.generation, new AbortController().signal), /identity changed/);
    assert.deepEqual(calls, ["/v2/info"]);
  } finally { globalThis.fetch = original; }
});

test("changing context or disconnecting makes a late successful read harmless even when abort is ignored", async () => {
  const coordinator = new RustReadCoordinator();
  let release!: (value: string) => void;
  const first = coordinator.run(() => new Promise<string>(resolve => { release = resolve; }));
  const second = await coordinator.run(async () => "current");
  assert.deepEqual(second, {current: true, value: "current"});
  release("stale source body"); assert.deepEqual(await first, {current: false});
  const third = coordinator.run(() => new Promise<string>(resolve => { release = resolve; }));
  coordinator.cancel(); release("body after disconnect"); assert.deepEqual(await third, {current: false});
});

test("a stale failed read cannot overwrite a newer successful view", async () => {
  const coordinator = new RustReadCoordinator(); let reject!: (error: Error) => void;
  const old = coordinator.run(() => new Promise<string>((_, failure) => { reject = failure; }));
  assert.deepEqual(await coordinator.run(async () => "new"), {current: true, value: "new"});
  reject(new Error("late denied request")); assert.deepEqual(await old, {current: false});
});
