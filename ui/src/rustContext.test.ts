import assert from "node:assert/strict";
import test from "node:test";
import { parseRustContext, parseRustInfo, RUST_CONTEXT_COMPILER, utf8Sha256, utf8Size } from "./rustContext.ts";

async function fixture(route = "anthropic_direct") {
  const isFable = route === "anthropic_direct", index = isFable ? 0 : 1;
  const owner = "What changed? λ", evidence = "<script>not executable</script>\nObserved result 🧪", omitted = "Do not disclose this body";
  const system = "Retained fixture instruction", id = "context-one";
  const evidenceHash = await utf8Sha256(evidence), omittedHash = await utf8Sha256(omitted), ownerHash = await utf8Sha256(owner);
  const policy = {ordered_ids: ["grant:selected"], pinned_ids: ["grant:selected"], excluded_ids: ["grant:omitted"],
    max_source_bytes: 4096, max_output_tokens: 1024, transformations: "none", truncation: false};
  const bindings = {investigation_id: "investigation-one", human_session_id: "session-one", input_cutoff_session_version: 3,
    scientific_head: null, messages: [{message_id: "message-one", version: 1, insertion_session_version: 2, sha256: ownerHash, source_bytes: utf8Size(owner)}],
    inventory: [{id: "grant:selected", group: "evidence", sha256: evidenceHash, source_bytes: utf8Size(evidence)},
      {id: "grant:omitted", group: "evidence", sha256: omittedHash, source_bytes: utf8Size(omitted)}], grant_bindings: []};
  const content = JSON.stringify({owner_messages: [{message_id: "message-one", text: owner}],
    materials: [{id: "grant:selected", group: "evidence", sha256: evidenceHash, content: evidence}]});
  const model = isFable ? "claude-fable-5-1" : "moonshotai/kimi-k3";
  const request = {model, max_tokens: 1024, stream: false,
    messages: [...(isFable ? [] : [{role: "system", content: system}]), {role: "user", content}],
    ...(isFable ? {system} : {provider: {only: ["InferenceNet"], allow_fallbacks: false, require_parameters: true, data_collection: "deny"}})};
  const requestText = JSON.stringify(request, null, 1); // Intentionally not canonical: hash original retained bytes.
  const occurrence = (path: string, body: string) => [{message_index: index, request_jsonpath: `$.messages[${index}].content`,
    content_jsonpath: path, encoded_value_bytes: utf8Size(JSON.stringify(body)), encoding: "json_string_utf8_inside_content_envelope"}];
  const manifest = {schema_version: 1, context_id: id, compiler_version: RUST_CONTEXT_COMPILER,
    route, model, format: isFable ? "anthropic_messages_v1" : "openai_chat_v1",
    request_sha256: await utf8Sha256(requestText), request_bytes: utf8Size(requestText),
    source_bytes: utf8Size(owner) + utf8Size(evidence),
    source_bytes_definition: "sum_of_selected_original_and_owner_message_utf8_bytes_before_json_encoding",
    system: {sha256: await utf8Sha256(system), source_bytes: utf8Size(system), request_jsonpath: isFable ? "$.system" : "$.messages[0].content"},
    policy, bindings, owner_messages: [{message_id: "message-one", sha256: ownerHash, original_source_bytes: utf8Size(owner), selected: true,
      occurrences: occurrence("$.owner_messages[0].text", owner)}],
    inventory: [{id: "grant:selected", group: "evidence", sha256: evidenceHash, original_source_bytes: utf8Size(evidence),
      available: true, content_supplied: true, selected: true, omission_reason: null, occurrences: occurrence("$.materials[0].content", evidence)},
      {id: "grant:omitted", group: "evidence", sha256: omittedHash, original_source_bytes: utf8Size(omitted), available: true,
        content_supplied: false, selected: false, omission_reason: "explicitly_excluded", occurrences: []}],
    coverage: {scope: "caller_declared_inventory_and_owner_messages_only", fresh_request_only: true, originals_only: true,
      inventory_is_complete_lab_corpus: false, availability: "declared_inventory_membership_not_independently_probed",
      hidden_provider_state_access: false, provider_continuation_transferred: false},
    prepared: true, delivered: false, dispatch_authorized: false, live_qualified: false};
  const manifestText = JSON.stringify(manifest);
  return {schema_version: 1, context: {key: `research_context:${id}`, kind: "research_context", version: 1,
    data: {policy: {context_id: id, investigation_id: "investigation-one", route, message_ids: ["message-one"],
      inventory_grant_ids: ["selected", "omitted"], include_scientific_head: false,
      ...Object.fromEntries(Object.entries(policy).filter(([key]) => !["truncation", "transformations"].includes(key)))},
      bindings, compiler_version: RUST_CONTEXT_COMPILER, status: "retained_unsent", delivery: "not_attempted", dispatch_authorized: false,
      request_sha256: manifest.request_sha256, request_bytes: utf8Size(requestText), manifest_sha256: await utf8Sha256(manifestText), manifest_bytes: utf8Size(manifestText)}},
    request_json: requestText, manifest_json: manifestText, delivery: "not_attempted", dispatch_authorized: false,
    limitations: ["Fresh preparation only; no live qualification."]};
}

for (const route of ["anthropic_direct", "openrouter_inferencenet"]) test(`${route}: original bytes, Unicode, exact sources and omissions`, async () => {
  const raw = await fixture(route), value = await parseRustContext(raw, "context-one");
  assert.equal(value.requestText, raw.request_json);
  assert.equal(value.requestSha, await utf8Sha256(raw.request_json));
  assert.equal(value.sourceBytes, utf8Size("What changed? λ") + utf8Size("<script>not executable</script>\nObserved result 🧪"));
  assert.equal(value.sources[1].pinned, true);
  assert.equal(value.sources[1].content, "<script>not executable</script>\nObserved result 🧪");
  assert.equal(value.sources[2].content, null);
  assert.equal(value.sources[2].omission, "explicitly_excluded");
  assert.equal(value.cutoff, 3);
  assert.equal(value.route, route);
  assert.equal(value.requestText.includes("Do not disclose this body"), false);
});

test("wrong identity, size, hash, compiler and unsupported outer states fail closed", async () => {
  const raw = await fixture();
  await assert.rejects(parseRustContext(raw, "another-context"));
  for (const mutate of [
    (x: typeof raw) => { x.request_json += " "; },
    (x: typeof raw) => { x.context.data.manifest_sha256 = "0".repeat(64); },
    (x: typeof raw) => { x.context.data.compiler_version = "unknown"; },
    (x: typeof raw) => { x.context.version = Number.MAX_SAFE_INTEGER + 1; },
    (x: typeof raw) => { x.delivery = "delivered"; },
    (x: typeof raw) => { x.dispatch_authorized = true; },
  ]) { const changed = structuredClone(raw); mutate(changed); await assert.rejects(parseRustContext(changed, "context-one")); }
});

test("rehashing a malformed manifest cannot forge a valid selection or source cutoff", async () => {
  for (const mutate of [
    (m: any) => { m.inventory[1].selected = true; },
    (m: any) => { m.inventory[0].occurrences[0].content_jsonpath = "$.materials[1].content"; },
    (m: any) => { m.policy.truncation = true; },
    (m: any) => { m.owner_messages[0].sha256 = "0".repeat(64); },
    (m: any) => { m.coverage.inventory_is_complete_lab_corpus = true; },
    (m: any) => { m.source_bytes += 1; },
  ]) {
    const raw = await fixture(), manifest = JSON.parse(raw.manifest_json); mutate(manifest);
    raw.manifest_json = JSON.stringify(manifest); raw.context.data.manifest_sha256 = await utf8Sha256(raw.manifest_json);
    raw.context.data.manifest_bytes = utf8Size(raw.manifest_json);
    await assert.rejects(parseRustContext(raw, "context-one"));
  }
  const raw = await fixture(), manifest = JSON.parse(raw.manifest_json);
  manifest.bindings.messages[0].insertion_session_version = 4;
  raw.context.data.bindings = manifest.bindings;
  raw.manifest_json = JSON.stringify(manifest); raw.context.data.manifest_sha256 = await utf8Sha256(raw.manifest_json);
  raw.context.data.manifest_bytes = utf8Size(raw.manifest_json);
  await assert.rejects(parseRustContext(raw, "context-one"));
});

test("store info requires exact safe identity values; it is not a capability declaration", () => {
  const valid = {schema_version: 15, generation: "generation-one", sequence: 12, head: "a".repeat(64)};
  assert.deepEqual(parseRustInfo(valid), valid);
  for (const value of [{...valid, sequence: 1.5}, {...valid, head: "wrong"}, {...valid, generation: "../path"}])
    assert.throws(() => parseRustInfo(value));
});
