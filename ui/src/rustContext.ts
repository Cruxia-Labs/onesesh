/** Read-only projection of the Rust fresh-context contract. No command creation. */
export const RUST_CONTEXT_COMPILER = "lab-context.fresh-originals.v1";
export const MAX_RETAINED_BYTES = 4 * 1024 * 1024;
export type ObjectValue = Record<string, unknown>;
export interface RustInfo { schema_version: number; generation: string; sequence: number; head: string }
export interface SourceOccurrence {
  message_index: number; request_jsonpath: string; content_jsonpath: string; encoded_value_bytes: number;
}
export interface RustSource {
  id: string; group: string; sha256: string; bytes: number; selected: boolean;
  omission: "explicitly_excluded" | "not_selected" | null; pinned: boolean;
  occurrences: SourceOccurrence[]; content: string | null;
}
export interface RustContext {
  id: string; version: number; investigation: string; session: string; cutoff: number;
  route: string; model: string; requestSha: string; manifestSha: string;
  requestBytes: number; sourceBytes: number; maxSourceBytes: number; maxOutputTokens: number;
  scientificHead: { version: number; sha256: string } | null;
  sources: RustSource[]; orderedIds: string[]; requestText: string; manifestText: string;
  limitations: string[];
}
export const isObject = (value: unknown): value is ObjectValue =>
  value !== null && typeof value === "object" && !Array.isArray(value);
export const validId = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_.:-]{1,200}$/.test(value);
const hash = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const integer = (value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
export const utf8Size = (value: string): number => new TextEncoder().encode(value).length;
function need(value: unknown): asserts value {
  if (!value) throw new Error("The retained context does not match its supported identity and content contract. No source bodies are displayed.");
}
function object(value: unknown): ObjectValue { need(isObject(value)); return value; }
function list(value: unknown, limit: number): unknown[] { need(Array.isArray(value) && value.length <= limit); return value; }
function ids(value: unknown, limit: number): string[] {
  const rows = list(value, limit); need(rows.every(validId) && new Set(rows).size === rows.length); return rows;
}
function text(value: unknown, maximum = MAX_RETAINED_BYTES): string {
  need(typeof value === "string" && utf8Size(value) <= maximum); return value;
}
function json(value: string): ObjectValue {
  try { return object(JSON.parse(value)); } catch { need(false); }
}
function same(a: unknown, b: unknown, depth = 0): boolean {
  if (depth > 64) return false;
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b))
    return a.length === b.length && a.every((item, index) => same(item, b[index], depth + 1));
  if (isObject(a) && isObject(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && same(a[key], b[key], depth + 1));
  }
  return false;
}
export async function utf8Sha256(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}
export function parseRustInfo(value: unknown): RustInfo {
  const info = object(value);
  need(integer(info.schema_version, 1) && validId(info.generation) && integer(info.sequence) && hash(info.head));
  return { schema_version: info.schema_version, generation: info.generation, sequence: info.sequence, head: info.head };
}
function occurrences(value: unknown, selected: boolean, messageIndex: number, path: string, content: string | null): SourceOccurrence[] {
  const rows = list(value, 1); need(rows.length === (selected ? 1 : 0));
  return rows.map(raw => {
    const row = object(raw);
    need(row.message_index === messageIndex && row.request_jsonpath === `$.messages[${messageIndex}].content` &&
      row.content_jsonpath === path && integer(row.encoded_value_bytes, 0, MAX_RETAINED_BYTES) &&
      row.encoding === "json_string_utf8_inside_content_envelope");
    // The size belongs to one encoded occurrence, not an additive token estimate.
    // Rust's JSON string encoder has the same escape behavior for these strings.
    need(content !== null && row.encoded_value_bytes === utf8Size(JSON.stringify(content)));
    return { message_index: messageIndex, request_jsonpath: String(row.request_jsonpath),
      content_jsonpath: path, encoded_value_bytes: row.encoded_value_bytes };
  });
}

export async function parseRustContext(value: unknown, expectedId: string): Promise<RustContext> {
  need(validId(expectedId));
  const outer = object(value), entity = object(outer.context), data = object(entity.data);
  need(outer.schema_version === 1 && outer.delivery === "not_attempted" && outer.dispatch_authorized === false &&
    entity.key === `research_context:${expectedId}` && entity.kind === "research_context" && integer(entity.version, 1));
  const requestText = text(outer.request_json), manifestText = text(outer.manifest_json, 16 * 1024 * 1024);
  need(hash(data.request_sha256) && hash(data.manifest_sha256) && data.request_bytes === utf8Size(requestText) &&
    data.manifest_bytes === utf8Size(manifestText) && data.compiler_version === RUST_CONTEXT_COMPILER &&
    data.status === "retained_unsent" && data.delivery === "not_attempted" && data.dispatch_authorized === false);
  const [requestSha, manifestSha] = await Promise.all([utf8Sha256(requestText), utf8Sha256(manifestText)]);
  need(requestSha === data.request_sha256 && manifestSha === data.manifest_sha256);
  const request = json(requestText), manifest = json(manifestText), policy = object(manifest.policy);
  const retainedPolicy = object(data.policy), bindings = object(manifest.bindings), coverage = object(manifest.coverage);
  need(manifest.schema_version === 1 && manifest.context_id === expectedId && retainedPolicy.context_id === expectedId &&
    manifest.compiler_version === RUST_CONTEXT_COMPILER && manifest.request_sha256 === requestSha &&
    manifest.request_bytes === data.request_bytes && same(bindings, data.bindings) &&
    manifest.prepared === true && manifest.delivered === false && manifest.dispatch_authorized === false && manifest.live_qualified === false);
  need(validId(bindings.investigation_id) && validId(bindings.human_session_id) && integer(bindings.input_cutoff_session_version, 1) &&
    retainedPolicy.investigation_id === bindings.investigation_id);
  need(coverage.scope === "caller_declared_inventory_and_owner_messages_only" && coverage.fresh_request_only === true &&
    coverage.originals_only === true && coverage.inventory_is_complete_lab_corpus === false &&
    coverage.availability === "declared_inventory_membership_not_independently_probed" &&
    coverage.hidden_provider_state_access === false && coverage.provider_continuation_transferred === false);
  const ordered = ids(policy.ordered_ids, 65), pinned = ids(policy.pinned_ids, 65), excluded = ids(policy.excluded_ids, 65);
  need(same(ordered, retainedPolicy.ordered_ids) && same(pinned, retainedPolicy.pinned_ids) && same(excluded, retainedPolicy.excluded_ids) &&
    pinned.every(id => ordered.includes(id)) && excluded.every(id => !ordered.includes(id)) &&
    integer(policy.max_source_bytes, 1, 1024 * 1024) && policy.max_source_bytes === retainedPolicy.max_source_bytes &&
    integer(policy.max_output_tokens, 1, 65536) && policy.max_output_tokens === retainedPolicy.max_output_tokens &&
    policy.transformations === "none" && policy.truncation === false);
  const route = manifest.route;
  need((route === "anthropic_direct" || route === "openrouter_inferencenet") && retainedPolicy.route === route);
  const isFable = route === "anthropic_direct", index = isFable ? 0 : 1;
  const model = isFable ? "claude-fable-5-1" : "moonshotai/kimi-k3";
  need(manifest.model === model && request.model === model && request.stream === false &&
    request.max_tokens === policy.max_output_tokens && manifest.format === (isFable ? "anthropic_messages_v1" : "openai_chat_v1"));
  const messages = list(request.messages, 2);
  need(messages.length === index + 1 && object(messages[index]).role === "user");
  if (!isFable) need(object(messages[0]).role === "system" && same(request.provider,
    {only: ["InferenceNet"], allow_fallbacks: false, require_parameters: true, data_collection: "deny"}));
  const system = text(isFable ? request.system : object(messages[0]).content), systemMeta = object(manifest.system);
  need(await utf8Sha256(system) === systemMeta.sha256 && utf8Size(system) === systemMeta.source_bytes &&
    systemMeta.request_jsonpath === (isFable ? "$.system" : "$.messages[0].content"));
  const content = json(text(object(messages[index]).content));
  const ownerRows = list(manifest.owner_messages, 16), owners = list(content.owner_messages, 16), ownerBindings = list(bindings.messages, 16);
  need(ownerRows.length > 0 && owners.length === ownerRows.length && ownerBindings.length === owners.length);
  const messageIds = ids(retainedPolicy.message_ids, 16);
  const sources: RustSource[] = [];
  for (const [position, raw] of ownerRows.entries()) {
    const row = object(raw), owner = object(owners[position]), binding = object(ownerBindings[position]);
    const body = text(owner.text);
    need(validId(row.message_id) && owner.message_id === row.message_id && messageIds[position] === row.message_id &&
      binding.message_id === row.message_id && integer(binding.version, 1) && integer(binding.insertion_session_version, 1) &&
      binding.insertion_session_version <= bindings.input_cutoff_session_version && row.selected === true &&
      hash(row.sha256) && row.sha256 === await utf8Sha256(body) && row.sha256 === binding.sha256 &&
      row.original_source_bytes === utf8Size(body) && row.original_source_bytes === binding.source_bytes);
    sources.push({id: `message:${row.message_id}`, group: "intent_constraints", sha256: row.sha256,
      bytes: utf8Size(body), selected: true, omission: null, pinned: false, content: body,
      occurrences: occurrences(row.occurrences, true, index, `$.owner_messages[${position}].text`, body)});
  }
  need(messageIds.length === owners.length && new Set(sources.map(row => row.id)).size === sources.length);
  const inventory = list(manifest.inventory, 65), materials = list(content.materials, 65), inventoryBindings = list(bindings.inventory, 65);
  need(materials.length === ordered.length && inventory.length === inventoryBindings.length);
  const seen = new Set<string>();
  for (const raw of inventory) {
    const row = object(raw);
    need(validId(row.id) && !seen.has(row.id) && hash(row.sha256) && integer(row.original_source_bytes) && row.available === true);
    seen.add(row.id);
    const group = text(row.group, 40);
    need(["intent_constraints", "evidence", "prior_work", "assumptions", "open_questions"].includes(group));
    const binding = object(inventoryBindings.find(item => object(item).id === row.id));
    need(binding.sha256 === row.sha256 && binding.source_bytes === row.original_source_bytes && binding.group === group);
    const position = ordered.indexOf(row.id), selected = position >= 0;
    const omission = selected ? null : excluded.includes(row.id) ? "explicitly_excluded" : "not_selected";
    need(row.selected === selected && row.content_supplied === selected && row.omission_reason === omission);
    let body: string | null = null;
    if (selected) {
      const material = object(materials[position]); body = text(material.content);
      need(material.id === row.id && material.sha256 === row.sha256 && material.group === group &&
        utf8Size(body) === row.original_source_bytes && await utf8Sha256(body) === row.sha256);
    }
    sources.push({id: row.id, group, sha256: row.sha256, bytes: row.original_source_bytes, selected, omission,
      pinned: pinned.includes(row.id), content: body,
      occurrences: occurrences(row.occurrences, selected, index, `$.materials[${position}].content`, body)});
  }
  need([...ordered, ...pinned, ...excluded].every(id => seen.has(id)));
  const sourceBytes = sources.reduce((sum, item) => sum + (item.selected ? item.bytes : 0), 0);
  need(manifest.source_bytes === sourceBytes && sourceBytes <= policy.max_source_bytes &&
    manifest.source_bytes_definition === "sum_of_selected_original_and_owner_message_utf8_bytes_before_json_encoding");
  let scientificHead: RustContext["scientificHead"] = null;
  if (bindings.scientific_head !== null) {
    const bound = object(bindings.scientific_head), head = object(bound.head);
    need(integer(bound.version, 1) && hash(head.history_sha256));
    scientificHead = { version: bound.version, sha256: head.history_sha256 };
  }
  const limitations = list(outer.limitations, 16).map(item => text(item, 4096));
  return {id: expectedId, version: entity.version, investigation: bindings.investigation_id,
    session: bindings.human_session_id, cutoff: bindings.input_cutoff_session_version, route, model,
    requestSha, manifestSha, requestBytes: utf8Size(requestText), sourceBytes,
    maxSourceBytes: policy.max_source_bytes, maxOutputTokens: policy.max_output_tokens,
    scientificHead, sources, orderedIds: ordered, requestText, manifestText, limitations};
}
