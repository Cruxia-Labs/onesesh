import assert from "node:assert/strict";
import test from "node:test";
import {capturePage, capturePageId, captureStream, captureStreamId, selectedMessage} from "./codexCapture.ts";
import {ConversationHttpError, RustConversationClient} from "./rustConversationApi.ts";
import {RustReadCoordinator} from "./rustApi.ts";

const session = "cx-session-demo", investigation = "cx-investigation-demo";
const streamId = "cx-capture-stream-7c1dc8f84c933644d180618ea55bfbf3aa9abd321e1c18cf8821780e7b6a3347";
const pageId = "ac998e990610d259b0b72fa320a5394260fd75f5b4acd5bfe221d8b3a2625fce";
const earlierId = "5cdc2108b976f0953ded9d58aba3b10f9c58d054b19f6b863bd6aa6fd57137f1";
const info = {generation: "local-demo", schema_version: 22, head: "a".repeat(64), sequence: 8};
const scope = {stream_id: streamId, session_id: session, investigation_id: investigation};
function stream() {
  return {key: "codex_capture_stream:" + streamId, kind: "codex_capture_stream", version: 2,
    data: {...scope, cursor: "event-7", last_page_command_id: "cmd-two", phase: "live"}};
}
function page(earlier = false) {
  return {key: "codex_capture_page:" + (earlier ? earlierId : pageId), kind: "codex_capture_page", version: 1,
    data: {...scope, cursor: earlier ? "event-3" : "event-7", previous_cursor: earlier ? null : "event-3",
      phase: earlier ? "backfill" : "live", page_command_id: earlier ? "cmd-one" : "cmd-two", stream_version: earlier ? 1 : 2,
      items: [{item_id: "source-a", artifact_sha256: "b".repeat(64), grant_id: "grant-a", grant_version: 2, preview: "private body"}],
      omissions: [{item_id: "source-b", reason: "redacted", body: "<script>secret</script>"}]}};
}
const signal = () => new AbortController().signal;
const path = (kind: string, id: string) => "/v2/entities/" + encodeURIComponent(kind + ":" + id);

test("source stream and page keys match the Python and Rust canonical array hashes", async () => {
  assert.equal(await captureStreamId(session, investigation), streamId);
  assert.equal(await capturePageId(streamId, "event-7"), pageId);
  assert.equal(await capturePageId(streamId, "event-3"), earlierId);
});

test("reading current then previous coverage uses only authenticated GETs and projects source IDs", async () => {
  const seen: string[] = [];
  const client = new RustConversationClient("owner-fixture", async (url, init) => {
    seen.push(url);
    assert.equal(init.method, "GET"); assert.equal(init.body, undefined);
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer owner-fixture");
    if (url === "/v2/info") return Response.json(info);
    if (url === path("codex_capture_stream", streamId)) return Response.json(stream());
    if (url === path("codex_capture_page", earlierId)) return Response.json(page(true));
    assert.equal(url, path("codex_capture_page", pageId)); return Response.json(page());
  });
  const current = await client.readCodexCapture(info, session, investigation, signal());
  assert.equal(current.kind, "available");
  if (current.kind !== "available") throw Error();
  assert.deepEqual(current.page.selected, [{id: "source-a", grantId: "grant-a", version: 2, digest: "b".repeat(64)}]);
  assert.deepEqual(current.page.omitted, [{id: "source-b", reason: "redacted"}]);
  assert.ok(!JSON.stringify(current).includes("private body") && !JSON.stringify(current).includes("script"));
  const previous = await client.readCodexCapture(info, session, investigation, signal(), current);
  assert.ok(previous.kind === "available" && previous.stream.cursor === "event-7" && previous.page.cursor === "event-3"
    && previous.page.phase === "backfill" && previous.page.previous === null);
  assert.deepEqual(seen, [pageId, earlierId].flatMap(id => ["/v2/info", path("codex_capture_stream", streamId), path("codex_capture_page", id), "/v2/info"]));
});

test("selected message bytes must identify the exact captured item in its original generation and episode", () => {
  const streamView = captureStream(stream(), streamId, session, investigation);
  const coverage = {kind: "available" as const, ...info, session, investigation, stream: streamView,
    page: capturePage(page(), pageId, streamView, session, investigation, "event-7", 2)};
  const packet = {schema: "catechism-selected-codex-item/1", generation: info.generation, session_id: session,
    investigation_id: investigation, item_id: "source-a", role: "assistant", text: "Two lines.\r\n雪."};
  const bytes = (value: object) => new TextEncoder().encode(JSON.stringify(value));
  assert.deepEqual(selectedMessage(bytes(packet), coverage, "source-a"), {id: "source-a", role: "assistant", text: packet.text});
  for (const change of [{generation: "other"}, {session_id: "other"}, {investigation_id: "other"}, {item_id: "source-b"},
    {role: "system"}, {schema: "generic-record"}, {text: "雪".repeat(22_000)}]) {
    assert.throws(() => selectedMessage(bytes({...packet, ...change}), coverage, "source-a"));
  }
});

test("missing and unsupported streams, access denial and moving heads retain distinct outcomes", async () => {
  for (const name of ["missing", "unavailable", "denied", "changed-head", "missing-page"]) {
    let heads = 0;
    const client = new RustConversationClient("fixture", async url => {
      if (url === "/v2/info") return Response.json(name === "changed-head" && heads++ > 0 ? {...info, head: "c".repeat(64), sequence: 9} : info);
      if (url.includes("stream%3A")) {
        if (["missing", "unavailable"].includes(name)) return Response.json({error: name === "missing" ? "not_found" : "route_missing"}, {status: 404});
        if (name === "denied") return Response.json({error: "forbidden"}, {status: 403});
        return Response.json(stream());
      }
      return name === "missing-page" ? Response.json({error: "not_found"}, {status: 404}) : Response.json(page());
    });
    const request = client.readCodexCapture(info, session, investigation, signal());
    if (["missing", "unavailable"].includes(name)) assert.deepEqual(await request, {kind: name});
    else if (name === "denied") await assert.rejects(request, (e: unknown) => e instanceof ConversationHttpError && e.status === 403);
    else await assert.rejects(request);
  }
});

test("mismatched episodes, corrupt cursor history, oversized lists and unrecognized reasons fail closed", () => {
  const current = captureStream(stream(), streamId, session, investigation);
  for (const change of [{session_id: "other"}, {cursor: "old"}, {page_command_id: "other"}, {stream_version: 3},
    {previous_cursor: null}, {previous_cursor: "event-7"}, {phase: "backfill"}, {omissions: [{item_id: "source-a", reason: "redacted"}]},
    {omissions: [{item_id: "b", reason: "unknown"}]},
    {items: Array(65).fill(page().data.items[0])}]) {
    const wrong = page(); Object.assign(wrong.data, change);
    assert.throws(() => capturePage(wrong, pageId, current, session, investigation, "event-7", 2));
  }
});

test("backward navigation stops before fetching a page from a stale stream or another investigation", async () => {
  let latest = stream(), pages = 0;
  const client = new RustConversationClient("fixture", async url => {
    if (url === "/v2/info") return Response.json(info);
    if (url === path("codex_capture_stream", streamId)) return Response.json(latest);
    pages++; return Response.json(page());
  });
  const current = await client.readCodexCapture(info, session, investigation, signal());
  if (current.kind !== "available") throw Error("Expected current page");
  await assert.rejects(client.readCodexCapture(info, session, investigation, signal(), {...current, investigation: "other"}));
  await assert.rejects(client.readCodexCapture(info, session, investigation, signal(), {...current, generation: "other"}));
  latest = {...latest, version: 3, data: {...latest.data, cursor: "event-8", last_page_command_id: "cmd-three"}};
  await assert.rejects(client.readCodexCapture(info, session, investigation, signal(), current));
  assert.equal(pages, 1);
});

test("disconnect drops a pending capture read even when the transport ignores cancellation", async () => {
  const coordinator = new RustReadCoordinator(), reached = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
  const client = new RustConversationClient("fixture", async url => {
    if (url === "/v2/info") return Response.json(info);
    reached.resolve(); await release.promise; return Response.json(stream());
  });
  const request = coordinator.run(s => client.readCodexCapture(info, session, investigation, s));
  await reached.promise; coordinator.cancel(); release.resolve(); assert.deepEqual(await request, {current: false});
});
