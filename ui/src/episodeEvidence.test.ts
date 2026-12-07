import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import test from "node:test";
import {fetchEpisodeEvidence} from "./episodeEvidence.ts";
import type {ConversationFetch} from "./rustConversationApi.ts";

const path = "/v2/sessions/session_1/investigations/inv-2/evidence/grant-3/12?generation=fixture";
const original = Uint8Array.of(0, 255, 13, 10);
const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const pin = hash(original);
function response(parts: Uint8Array[], metadata: Record<string, string> = {}) {
  return new Response(new ReadableStream<Uint8Array>({start(controller) {
    for (const part of parts) controller.enqueue(part);
    controller.close();
  }}), {headers: {"content-type": "application/octet-stream", "content-length": String(original.length),
    "x-artifact-sha256": pin, "cache-control": "no-store", ...metadata}});
}

test("preserves binary and empty native bodies and sends exactly one scoped same-origin GET", async () => {
  let calls = 0;
  const transport: ConversationFetch = async (input, init) => {
    calls++;
    assert.equal(input, path);
    assert.deepEqual([init.method, init.mode, init.credentials, init.cache, init.redirect, init.body],
      ["GET", "same-origin", "omit", "no-store", "error", undefined]);
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer fixture");
    assert.equal(new Headers(init.headers).get("Accept"), "application/octet-stream");
    return response([original.slice(0, 1), original.slice(1)]);
  };
  assert.deepEqual(await fetchEpisodeEvidence(transport, "fixture", path, pin), original);
  assert.equal(calls, 1);
  const empty = new Uint8Array();
  const headers = {"content-length": "0", "x-artifact-sha256": hash(empty), "content-type": "application/octet-stream",
    "cache-control": "no-store"};
  assert.deepEqual(await fetchEpisodeEvidence(async () => new Response(null, {headers}), "fixture", path, hash(empty)), empty);
});

test("invalid route, credentials, identity and deadline refuse before contacting the lab", async () => {
  let requests = 0;
  const transport = async () => {requests++; return response([original]);};
  for (const bad of ["https://foreign.example" + path, "//foreign.example" + path, path.replace("inv-2/", "../"),
    path.replace("grant-3", "%2F"), path.replace("/12?", "/0?"), path.replace("/12?", "/18446744073709551616?"),
    path + "#other", path + "&generation=other", path + "\n", "/v2/artifacts/" + pin]) {
    await assert.rejects(fetchEpisodeEvidence(transport, "fixture", bad, pin));
  }
  await assert.rejects(fetchEpisodeEvidence(transport, "fixture\r\nkey", path, pin));
  await assert.rejects(fetchEpisodeEvidence(transport, "fixture", path, pin.toUpperCase()));
  await assert.rejects(fetchEpisodeEvidence(transport, "fixture", path, pin, undefined, 0));
  await assert.rejects(fetchEpisodeEvidence(transport, "fixture", path, pin, AbortSignal.abort()));
  assert.equal(requests, 0);
});

test("refuses redirects and revoked grants, including a transport reporting a successful redirected response", async () => {
  for (const status of [206, 302, 403, 409]) {
    await assert.rejects(fetchEpisodeEvidence(async () => new Response("hidden failure details", {status}),
      "fixture", path, pin), /did not return the selected evidence/);
  }
  const redirected = response([original]);
  Object.defineProperty(redirected, "redirected", {value: true});
  await assert.rejects(fetchEpisodeEvidence(async () => redirected, "fixture", path, pin));
  const wrong = response([original]);
  Object.defineProperty(wrong, "url", {value: "https://foreign.example" + path});
  await assert.rejects(fetchEpisodeEvidence(async () => wrong, "fixture", path, pin), /different location/);
});

test("refuses ambiguous headers, oversize or changed bodies, and a truncated stream", async () => {
  for (const [key, values] of Object.entries({"content-type": ["application/json", "application/octet-stream, text/plain"],
    "content-length": ["16777217", "4, 4", "-1", "04", "3", "5"], "x-artifact-sha256": ["c".repeat(64)],
    "cache-control": ["public"], "transfer-encoding": ["chunked"], "content-encoding": ["gzip"]})) {
    for (const value of values) await assert.rejects(fetchEpisodeEvidence(async () =>
      response([original], {[key]: value}), "fixture", path, pin));
  }
  for (const missing of ["content-length", "content-type", "x-artifact-sha256"]) {
    const answer = response([original]);
    answer.headers.delete(missing);
    await assert.rejects(fetchEpisodeEvidence(async () => answer, "fixture", path, pin));
  }
  await assert.rejects(fetchEpisodeEvidence(async () => response([Uint8Array.of(1, 255, 13, 10)]),
    "fixture", path, pin), /differ from the selected digest/);
  const answer = response([]);
  await assert.rejects(fetchEpisodeEvidence(async () => answer, "fixture", path, pin), /incomplete/);
});

test("aborts hanging response bodies and enforces the deadline even on an unresponsive transport", async () => {
  let cancelled = false;
  const signal = new AbortController();
  let started!: () => void;
  const reading = new Promise<void>(resolve => {started = resolve;});
  const transport = async () => new Response(new ReadableStream({
    pull() {started();}, cancel() {cancelled = true;},
  }), {headers: response([]).headers});
  const read = fetchEpisodeEvidence(transport, "fixture", path, pin, signal.signal);
  await reading;
  signal.abort(new Error("Switched investigation"));
  await assert.rejects(read, /Switched investigation/);
  assert.equal(cancelled, true);
  await assert.rejects(fetchEpisodeEvidence(() => new Promise<Response>(() => {}), "fixture", path, pin, undefined, 15),
    /timed out/);
  const emptyChunks = async () => new Response(new ReadableStream<Uint8Array>({
    pull(stream) {stream.enqueue(new Uint8Array());},
  }), {headers: response([]).headers});
  await assert.rejects(fetchEpisodeEvidence(emptyChunks, "fixture", path, pin, undefined, 15), /timed out/);
});
