import assert from "node:assert/strict";
import test from "node:test";
import { ApiError, getEvidence, getSnapshot, ReadCoordinator } from "./api.ts";

const empty = {
  schema_version: 1,
  read_only: true,
  head: "head-1",
  paused: true,
  questions: [],
  branches: [],
  models: [],
  runs: [],
  records: [],
  budget: {},
};
const digest = "a".repeat(64);

test("snapshot uses authenticated GET with no cookies, redirect, or cached fallback", async () => {
  const original = globalThis.fetch;
  const signal = new AbortController().signal;
  let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls += 1;
    assert.equal(url, "/api/snapshot");
    assert.equal(options?.method, "GET");
    assert.deepEqual(options?.headers, {
      Authorization: "Bearer session-secret",
      Accept: "application/json",
    });
    assert.equal(options?.signal, signal);
    assert.equal(options?.credentials, "omit");
    assert.equal(options?.redirect, "error");
    assert.equal(options?.cache, "no-store");
    return Response.json(empty);
  };
  try {
    await assert.rejects(
      () => getSnapshot("", signal),
      /Enter a session token/,
    );
    assert.equal(calls, 0);
    assert.deepEqual(await getSnapshot("session-secret", signal), empty);
    assert.equal(calls, 1);
  } finally {
    globalThis.fetch = original;
  }
});

test("permission and malformed-response errors cannot become invented data or expose service internals", async () => {
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response("secret internal stack", { status: 403 });
    await assert.rejects(
      () => getSnapshot("token", new AbortController().signal),
      (error: unknown) =>
        error instanceof ApiError &&
        error.status === 403 &&
        !error.message.includes("secret"),
    );
    globalThis.fetch = async () => new Response("Not JSON", { status: 200 });
    await assert.rejects(
      () => getSnapshot("token", new AbortController().signal),
      /unreadable response/,
    );
    globalThis.fetch = async () => Response.json({ ...empty, runs: undefined });
    await assert.rejects(
      () => getSnapshot("token", new AbortController().signal),
      /runs collection/,
    );
  } finally {
    globalThis.fetch = original;
  }
});

test("evidence binds digest and revision and renders only supported permitted text", async () => {
  const original = globalThis.fetch;
  const evidence = {
    sha256: digest,
    media_type: "text/plain",
    text: "Retained source",
    size_bytes: 15,
    read_only: true,
    head: "head-1",
  };
  try {
    globalThis.fetch = async (url) => {
      assert.equal(url, `/api/evidence/${digest}`);
      return Response.json(evidence);
    };
    assert.deepEqual(
      await getEvidence(
        "token",
        digest,
        "head-1",
        new AbortController().signal,
      ),
      evidence,
    );
    await assert.rejects(
      () =>
        getEvidence("token", digest, "head-2", new AbortController().signal),
      /lab changed/,
    );
    globalThis.fetch = async () =>
      Response.json({ ...evidence, sha256: "b".repeat(64) });
    await assert.rejects(
      () =>
        getEvidence("token", digest, "head-1", new AbortController().signal),
      /no supported text preview/,
    );
    globalThis.fetch = async () =>
      Response.json({ ...evidence, text: undefined });
    await assert.rejects(
      () =>
        getEvidence("token", digest, "head-1", new AbortController().signal),
      /no supported text preview/,
    );
    await assert.rejects(
      () =>
        getEvidence(
          "token",
          "../../private",
          "head-1",
          new AbortController().signal,
        ),
      /not a valid SHA/,
    );
  } finally {
    globalThis.fetch = original;
  }
});

test("superseded reads abort and late responses cannot replace current selection", async () => {
  const coordinator = new ReadCoordinator();
  let resolveOld: ((value: string) => void) | undefined;
  let oldSignal: AbortSignal | undefined;
  const old = coordinator.run((signal) => {
    oldSignal = signal;
    return new Promise<string>((resolve) => {
      resolveOld = resolve;
    });
  });
  const current = coordinator.run(async () => "current");
  assert.equal(oldSignal?.aborted, true);
  resolveOld?.("stale");
  assert.deepEqual(await current, { current: true, value: "current" });
  assert.deepEqual(await old, { current: false });
});

test("disconnect cancels reads and suppresses errors from the old session", async () => {
  const coordinator = new ReadCoordinator();
  let rejectOld: ((reason: Error) => void) | undefined;
  const old = coordinator.run(
    () =>
      new Promise<string>((_, reject) => {
        rejectOld = reject;
      }),
  );
  coordinator.cancel();
  rejectOld?.(new Error("old session error"));
  assert.deepEqual(await old, { current: false });
  await assert.rejects(
    () =>
      coordinator.run(async () => {
        throw new Error("current failure");
      }),
    /current failure/,
  );
});
