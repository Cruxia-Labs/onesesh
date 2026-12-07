import assert from "node:assert/strict";
import test from "node:test";
import {parseDirectorProposal} from "./directorProposal.ts";
import {conversationBytes, conversationSha, type ConversationMessage} from "./rustConversation.ts";
import {RustConversationClient} from "./rustConversationApi.ts";

const generation = "generated";
const message: ConversationMessage = {
  id: "message", session: "session", version: 1, insertionVersion: 2, content: "Which Δ changed?",
};
async function proposal() {
  const batch = "batch-" + await conversationSha("collection");
  return {
    schema: "director-proposal/1", generation, session_id: message.session, investigation_id: "episode",
    investigator_id: "investigator", execution_id: "execution", collection_id: "collection",
    batch_id: batch, call_id: "provider-call", call_index: 0, result_id: "result-" + await conversationSha(batch + ":0"),
    issuer_live_qualified: false, observation: {
      human_session_id: message.session, investigation_id: "episode", label: "Parameter Δ", context_id: "context",
      manifest_sha256: "1".repeat(64), route: "anthropic_direct", model: "claude-fable-5-1", attempt_id: "attempt",
      visible_text_sha256: "2".repeat(64), visible_text_bytes: 87, source: {
        message_id: message.id, version: 1, insertion_session_version: message.insertionVersion,
        sha256: await conversationSha(message.content), source_bytes: conversationBytes(message.content),
      },
    },
  };
}
test("a resolved proposal matches the exact UTF-8 message, originating investigation and collection", async () => {
  const raw = await proposal();
  const read = (value: unknown) => parseDirectorProposal(value, generation, message, "episode");
  const verified = await read(raw);
  assert.equal(verified.sourceHash, await conversationSha(message.content));
  assert.equal(verified.label, "Parameter Δ");
  assert.equal(verified.issuerQualified, false);
  const observation = raw.observation, source = observation.source;
  for (const malformed of [
    {...raw, generation:"foreign"}, {...raw, investigation_id:"another"}, {...raw, collection_id:"another"},
    {...raw, result_id:"another"}, {...raw, call_index:1}, {...raw, issuer_live_qualified:"true"},
    {...raw, observation:{...observation, route:"openrouter_inferencenet"}},
    {...raw, observation:{...observation, source:{...source, source_bytes:message.content.length}}},
    {...raw, observation:{...observation, source:{...source, sha256:"f".repeat(64)}}},
    {...raw, observation:{...observation, source:{...source, insertion_session_version:3}}},
  ]) await assert.rejects(read(malformed));
});

test("director lookup authenticates only GETs and distinguishes scoped absence from failed reads", async () => {
  const raw = await proposal(), signal = new AbortController().signal;
  let code = 200, value: unknown = raw;
  const paths: string[] = [];
  const client = new RustConversationClient("test-token", async (path, init) => {
    paths.push(path);
    assert.equal(init.method, "GET");
    assert.equal(init.body, undefined);
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer test-token");
    return new Response(JSON.stringify(value), {status:code, headers:{"Content-Type":"application/json"}});
  });
  const read = (scope?: string) => client.latestDirectorProposal(generation, message, signal, scope);
  assert.equal((await read())?.label, raw.observation.label);
  assert.equal((await read("episode"))?.investigation, "episode");
  assert.deepEqual(paths, ["/v2/sessions/session/messages/message/director-proposal",
    "/v2/sessions/session/messages/message/director-proposal?investigation_id=episode"]);
  code = 404; value = {error:"not_found"};
  assert.equal(await read(), null);
  value = {error:"unknown_route"};
  await assert.rejects(read());
  for (code of [401, 403, 409, 500]) await assert.rejects(read());
});
