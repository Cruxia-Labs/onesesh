import type {EpisodeSnapshot} from "./episodeWorkbench.ts";
/** Explicit retained-record commands. No provider dispatch or generic command input. */
export const CONVERSATION_PENDING_KEY = "onesesh.rust-conversation.pending.v1";
export const CONVERSATION_SESSION_KEY = "onesesh.rust-conversation.session.v1";
export const CONVERSATION_LOCK = "onesesh.rust-conversation.writer.v1";
export const PAGE_SIZE = 20;
export type JsonObject = Record<string, unknown>;
export interface ConversationInfo { schema_version: number; generation: string; sequence: number; head: string }
export interface ConversationFocus {version: number; investigation: string | null}
export interface SessionFocusRead extends ConversationFocus {origin: {command_id: string; request_hash: string; sequence: number; head: string} | null}
export interface ConversationSession { id: string; version: number; focus?: ConversationFocus; messageViews?: boolean; recentMessageViews?: boolean; messageTopics?: boolean; directorProposals?: boolean }
export interface ConversationMessage { id: string; session: string; version: 1; insertionVersion: number; content: string; routing?: ConversationFocus }
export interface ConversationPage { items: ConversationMessage[]; nextCursor: number; hasMore: boolean }
export const CONVERSATION_INVESTIGATION_KEY = "onesesh.rust-conversation.investigation.v1";
export const CONVERSATION_CONTEXT_KEY = "onesesh.rust-conversation.context.v1";
export interface ConversationInvestigation { id: string; session: string; version: number; question: string; mode: string }
export type PreparationRoute = "anthropic_direct" | "openrouter_inferencenet";
export interface ConversationContextPolicy {
  context_id: string; investigation_id: string; message_ids: string[];
  inventory_grant_ids: []; include_scientific_head: false; route: PreparationRoute;
  max_output_tokens: number; max_source_bytes: number; ordered_ids: []; pinned_ids: []; excluded_ids: [];
}
interface ConversationEnvelope {
  schema_version: 2; command_id: string; expected_head: string; preconditions: Record<string, number>;
}
export type ConversationCommand = ConversationEnvelope & (
  | {type: "session.create"; payload: {session_id: string}}
  | {type: "message.append"; payload: {session_id: string; message_id: string; content: string; routing_focus_version?: number}}
  | {type: "session.set_focus"; payload: {session_id: string; investigation_id: string | null}}
  | {type: "message.set_topic"; payload: {session_id: string; message_id: string; label: string | null}}
  | {type: "investigation.create"; payload: {session_id: string; investigation_id: string; question: string}}
  | {type: "episode.record_followup_question"; payload: {session_id: string; investigation_id: string; followup_id: string; question: string}}
  | {type: "context.retain"; payload: ConversationContextPolicy});
export interface ConversationReceipt {
  command_id: string; request_hash: string; sequence: number; head: string;
  outcome: {entity_key: string; version: number; session_version?: number; request_sha256?: string; manifest_sha256?: string;
    status?: "retained_unsent" | "active" | "dismissed"; dispatch_authorized?: false; delivery?: "not_attempted"; investigation_id?: string | null; author_command_id?: string;
    message_id?: string; author?: "owner"; label?: string | null; previous_command_id?: string | null; source_sha256?: string; source_bytes?: number;
    session_id?: string; previous_investigation_id?: string | null; routing_focus_version?: number; routing_investigation_id?: string | null};
}
export interface PendingConversation {
  format: 1; generation: string; storeSchema: number; observedSequence: number;
  sessionVersion: number; command: ConversationCommand; requestJson: string; requestHash: string;
  episodeBinding?: {authorCommandId: string; sourceRecordId: string | null};
  routingInvestigation?: string | null;
  rejection?: {status: 400 | 404 | 409; category: "invalid" | "not_found" | "conflict"};
}
interface ReceiptReference {
  format: "1sesh.receipt-reference.v1"; generation: string; schema_version: number;
  command_id: string; request_hash: string; expected_head: string; observed_sequence: number;
}
export const RECEIPT_REFERENCE_LIMIT = 1024;
export type ConversationStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;
export const conversationId = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{1,120}$/.test(value);
export const conversationHash = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
export const conversationInteger = (value: unknown, min = 0): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= min;
export const conversationBytes = (value: string): number => new TextEncoder().encode(value).byteLength;
export function requireConversation(value: unknown, message = "The lab returned data that does not match this conversation. Nothing was confirmed."): asserts value {
  if (!value) throw new Error(message);
}
export function conversationObject(value: unknown): JsonObject {
  requireConversation(value !== null && typeof value === "object" && !Array.isArray(value)); return value as JsonObject;
}
function exact(value: JsonObject, keys: string): void { requireConversation(Object.keys(value).sort().join(",") === keys); }
export function conversationReceiptReference(pending: PendingConversation): string {
  const reference: ReceiptReference = {
    format: "1sesh.receipt-reference.v1", generation: pending.generation, schema_version: pending.storeSchema,
    command_id: pending.command.command_id, request_hash: pending.requestHash,
    expected_head: pending.command.expected_head, observed_sequence: pending.observedSequence,
  };
  return JSON.stringify(reference, null, 2);
}
export function parseConversationReceiptReference(raw: string): ReceiptReference {
  const message = "Paste a valid 1sesh receipt reference.";
  try {
    requireConversation(raw.length <= RECEIPT_REFERENCE_LIMIT);
    const obj = conversationObject(JSON.parse(raw));
    exact(obj, "command_id,expected_head,format,generation,observed_sequence,request_hash,schema_version");
    const {format, generation, schema_version, command_id, request_hash, expected_head, observed_sequence} = obj;
    requireConversation(format === "1sesh.receipt-reference.v1" && conversationId(generation) &&
      conversationInteger(schema_version, 1) && conversationId(command_id) && conversationHash(request_hash) &&
      conversationHash(expected_head) && conversationInteger(observed_sequence) && observed_sequence < Number.MAX_SAFE_INTEGER);
    return {format, generation, schema_version, command_id, request_hash, expected_head, observed_sequence};
  } catch { throw new Error(message); }
}
function unicode(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) { const next = value.charCodeAt(++i); if (!(next >= 0xdc00 && next <= 0xdfff)) return false; }
    else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}
export const validConversationContent = (value: unknown): value is string =>
  typeof value === "string" && unicode(value) && conversationBytes(value) >= 1 && conversationBytes(value) <= 65_536;
export const validTopicLabel = (value: unknown): value is string => typeof value === "string" && value.length > 0
  && value === value.trim() && unicode(value) && !/[\p{Cc}\p{Cf}]/u.test(value) && conversationBytes(value) <= 160;
/** Keys in these explicit command types are ASCII; compact sorted JSON matches lab-core's codec. */
export function conversationCanonical(value: unknown): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") { requireConversation(unicode(value)); return JSON.stringify(value); }
  if (typeof value === "number") { requireConversation(Number.isSafeInteger(value)); return String(value); }
  if (Array.isArray(value)) return `[${value.map(conversationCanonical).join(",")}]`;
  const obj = conversationObject(value);
  requireConversation(Object.keys(obj).every(key => /^[\x20-\x7e]+$/.test(key)));
  return `{${Object.keys(obj).sort().map(key => `${JSON.stringify(key)}:${conversationCanonical(obj[key])}`).join(",")}}`;
}
export async function conversationSha(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}
export function parseConversationInfo(value: unknown): ConversationInfo {
  const obj = conversationObject(value); exact(obj, "generation,head,schema_version,sequence");
  requireConversation(conversationId(obj.generation) && conversationHash(obj.head) && conversationInteger(obj.schema_version, 1) && conversationInteger(obj.sequence));
  return {generation: obj.generation, head: obj.head, schema_version: obj.schema_version, sequence: obj.sequence};
}
export function sameConversationGeneration(info: ConversationInfo, expected: Pick<ConversationInfo, "generation" | "schema_version">): void {
  requireConversation(info.generation === expected.generation && info.schema_version === expected.schema_version,
    "The lab identity changed. Reconnect to the original lab to resolve its saved command.");
}
export function parseConversationSession(value: unknown, id: string): ConversationSession {
  const obj = conversationObject(value), data = conversationObject(obj.data);
  exact(obj, "data,key,kind,version"); exact(data, "session_id");
  requireConversation(conversationId(id) && obj.key === `session:${id}` && obj.kind === "session" &&
    conversationInteger(obj.version, 1) && data.session_id === id);
  return {id, version: obj.version};
}
export function parseSessionFocus(value: unknown, session: string): SessionFocusRead {
  const obj = conversationObject(value);
  exact(obj,"investigation_id,origin,schema,session_id,version");
  requireConversation(obj.schema === "session-focus/1" && conversationId(session) && obj.session_id === session &&
    conversationInteger(obj.version) && (obj.investigation_id === null || conversationId(obj.investigation_id)));
  let origin: SessionFocusRead["origin"] = null;
  if (obj.version === 0) requireConversation(obj.investigation_id === null && obj.origin === null);
  else {
    const row = conversationObject(obj.origin); exact(row,"command_id,head,request_hash,sequence");
    requireConversation(conversationId(row.command_id) && conversationHash(row.head) && conversationHash(row.request_hash) &&
      conversationInteger(row.sequence, 1));
    origin = {command_id: row.command_id, request_hash: row.request_hash, sequence: row.sequence, head: row.head};
  }
  return {version: obj.version, investigation: obj.investigation_id, origin};
}
export function parseConversationInvestigation(value: unknown, id: string, session: string): ConversationInvestigation {
  const obj = conversationObject(value), data = conversationObject(obj.data);
  exact(obj, "data,key,kind,version"); exact(data, "accepted_plan_sha256,investigation_id,mode,question,session_id");
  requireConversation(conversationId(id) && obj.key === `investigation:${id}` && obj.kind === "investigation" &&
    conversationInteger(obj.version, 1) && data.investigation_id === id && data.session_id === session &&
    validConversationContent(data.question) && ["exploration", "planning", "execution"].includes(String(data.mode)) &&
    (data.accepted_plan_sha256 === null || conversationHash(data.accepted_plan_sha256)) &&
    (obj.version !== 1 || data.mode === "exploration" && data.accepted_plan_sha256 === null),
    "This investigation does not belong to the open session or its retained record is unsupported.");
  return {id, session, version: obj.version, question: data.question, mode: String(data.mode)};
}
/** A context envelope does not carry session_id; its sole session precondition is the binding. */
export function conversationCommandSession(command: ConversationCommand): string {
  if (command.type !== "context.retain") return command.payload.session_id;
  const keys = Object.keys(command.preconditions).filter(key => key.startsWith("session:"));
  requireConversation(keys.length === 1 && conversationId(keys[0].slice(8)));
  return keys[0].slice(8);
}
export function parseConversationMessage(value: unknown, session: string): ConversationMessage {
  const obj = conversationObject(value), data = conversationObject(obj.data);
  const routed = "routing_focus_version" in data;
  exact(obj, "data,key,kind,version"); exact(data, routed ? "content,insertion_session_version,message_id,routing_focus_version,routing_investigation_id,session_id" :
    "content,insertion_session_version,message_id,session_id");
  let routing: ConversationFocus | undefined;
  if (routed) {
    const version = data.routing_focus_version, investigation = data.routing_investigation_id;
    requireConversation(conversationInteger(version) && (investigation === null || version > 0 && conversationId(investigation)));
    routing = {version, investigation};
  }
  requireConversation(conversationId(data.message_id) && obj.key === `message:${data.message_id}` && obj.kind === "message" &&
    obj.version === 1 && data.session_id === session && validConversationContent(data.content) && conversationInteger(data.insertion_session_version, 2));
  return {id: data.message_id, session, version: 1, insertionVersion: data.insertion_session_version, content: data.content, ...(routing ? {routing} : {})};
}
export function parseConversationPageItems(items: unknown, hasMore: unknown, session: string, limit: number): ConversationMessage[] {
  requireConversation(conversationId(session) && Array.isArray(items) && items.length <= limit && typeof hasMore === "boolean" &&
    (!hasMore || items.length === limit));
  return extendConversationMessages([], items.map(item => parseConversationMessage(item, session)));
}
export function parseConversationPage(value: unknown, session: string, after: number, limit = PAGE_SIZE): ConversationPage {
  const obj = conversationObject(value); exact(obj, "has_more,items,next_cursor");
  const items = parseConversationPageItems(obj.items, obj.has_more, session, limit);
  requireConversation(conversationInteger(after) && conversationInteger(obj.next_cursor) && typeof obj.has_more === "boolean" &&
    (items.length ? obj.next_cursor > after : obj.next_cursor === after && !obj.has_more));
  return {items, nextCursor: obj.next_cursor, hasMore: obj.has_more};
}
/** Retained insertion positions define order; IDs and current global head do not. */
export function extendConversationMessages(previous: ConversationMessage[], next: ConversationMessage[]): ConversationMessage[] {
  const result = [...previous], ids = new Set(previous.map(item => item.id));
  for (const item of next) {
    const last = result.at(-1);
    requireConversation(!ids.has(item.id) && (!last || last.session === item.session && last.insertionVersion < item.insertionVersion));
    ids.add(item.id); result.push(item);
  }
  return result;
}
function parseCommand(value: unknown, sessionVersion: number): ConversationCommand {
  const obj = conversationObject(value), payload = conversationObject(obj.payload), preconditions = conversationObject(obj.preconditions);
  exact(obj, "command_id,expected_head,payload,preconditions,schema_version,type");
  requireConversation(obj.schema_version === 2 && conversationId(obj.command_id) && conversationHash(obj.expected_head));
  if (obj.type === "context.retain") {
    exact(payload, "context_id,excluded_ids,include_scientific_head,inventory_grant_ids,investigation_id,max_output_tokens,max_source_bytes,message_ids,ordered_ids,pinned_ids,route");
    requireConversation(conversationId(payload.context_id) && conversationId(payload.investigation_id) &&
      Array.isArray(payload.message_ids) && payload.message_ids.length >= 1 && payload.message_ids.length <= 16 &&
      payload.message_ids.every(conversationId) && new Set(payload.message_ids).size === payload.message_ids.length &&
      payload.include_scientific_head === false && ["inventory_grant_ids", "ordered_ids", "pinned_ids", "excluded_ids"].every(key => Array.isArray(payload[key]) && payload[key].length === 0) &&
      (payload.route === "anthropic_direct" || payload.route === "openrouter_inferencenet") &&
      conversationInteger(payload.max_output_tokens, 1) && payload.max_output_tokens <= 65536 &&
      conversationInteger(payload.max_source_bytes, 1) && payload.max_source_bytes <= 1048576 && conversationInteger(sessionVersion, 1));
    const sessionKeys = Object.keys(preconditions).filter(key => key.startsWith("session:"));
    requireConversation(sessionKeys.length === 1 && conversationId(sessionKeys[0].slice(8)) && preconditions[sessionKeys[0]] === sessionVersion);
    const investigationKey = `investigation:${payload.investigation_id}`, contextKey = `research_context:${payload.context_id}`;
    exact(preconditions, [sessionKeys[0], investigationKey, contextKey, ...payload.message_ids.map(id => `message:${id}`)].sort().join(","));
    requireConversation(conversationInteger(preconditions[investigationKey], 1) && preconditions[contextKey] === 0 && payload.message_ids.every(id => preconditions[`message:${id}`] === 1));
    return {schema_version: 2, command_id: obj.command_id, expected_head: obj.expected_head,
      preconditions: preconditions as Record<string, number>, type: "context.retain", payload: payload as unknown as ConversationContextPolicy};
  }
  requireConversation(conversationId(payload.session_id));
  const sessionKey = `session:${payload.session_id}`;
  requireConversation(preconditions[sessionKey] === sessionVersion);
  if (obj.type === "message.set_topic") {
    exact(payload, "label,message_id,session_id");
    requireConversation(conversationId(payload.message_id) && (payload.label === null || validTopicLabel(payload.label)));
    const messageKey = `message:${payload.message_id}`, topicKey = `message_topic:${payload.message_id}`;
    exact(preconditions, [sessionKey,messageKey,topicKey].sort().join(","));
    requireConversation(conversationInteger(sessionVersion, 2) && preconditions[messageKey] === 1 &&
      conversationInteger(preconditions[topicKey], payload.label === null ? 1 : 0) && preconditions[topicKey] < Number.MAX_SAFE_INTEGER);
    return {schema_version:2, command_id:obj.command_id, expected_head:obj.expected_head, preconditions:preconditions as Record<string,number>,
      type:obj.type,payload:{session_id:payload.session_id,message_id:payload.message_id,label:payload.label}};
  }
  if (obj.type === "session.set_focus") {
    exact(payload, "investigation_id,session_id");
    const investigation = payload.investigation_id, focusKey = `session_focus:${payload.session_id}`;
    requireConversation(conversationInteger(sessionVersion, 1) && (investigation === null || conversationId(investigation)) &&
      conversationInteger(preconditions[focusKey]) && preconditions[focusKey] < Number.MAX_SAFE_INTEGER);
    const keys = [sessionKey, focusKey];
    if (investigation !== null) {
      const target = `investigation:${investigation}`; keys.push(target);
      requireConversation(conversationInteger(preconditions[target], 1));
    }
    exact(preconditions,keys.sort().join(","));
    return {schema_version:2, command_id:obj.command_id, expected_head:obj.expected_head, preconditions:preconditions as Record<string,number>,
      type:obj.type, payload:{session_id:payload.session_id, investigation_id:investigation}};
  }
  if (obj.type === "episode.record_followup_question") {
    exact(payload, "followup_id,investigation_id,question,session_id");
    requireConversation(conversationInteger(sessionVersion, 1) && conversationId(payload.investigation_id) &&
      conversationId(payload.followup_id) && validConversationContent(payload.question));
    const investigationKey = `investigation:${payload.investigation_id}`, actionKey = `episode_action:${payload.investigation_id}`;
    exact(preconditions, [sessionKey, investigationKey, actionKey].sort().join(","));
    requireConversation(conversationInteger(preconditions[investigationKey], 1) && conversationInteger(preconditions[actionKey], 1));
    return {schema_version: 2, command_id: obj.command_id, expected_head: obj.expected_head,
      preconditions: preconditions as Record<string, number>, type: obj.type,
      payload: {session_id: payload.session_id, investigation_id: payload.investigation_id, followup_id: payload.followup_id, question: payload.question}};
  }
  if (obj.type === "session.create") {
    exact(payload, "session_id"); exact(preconditions, sessionKey); requireConversation(sessionVersion === 0);
    return {schema_version: 2, command_id: obj.command_id, expected_head: obj.expected_head, preconditions: {[sessionKey]: 0}, type: obj.type, payload: {session_id: payload.session_id}};
  }
  if (obj.type === "investigation.create") {
    exact(payload, "investigation_id,question,session_id");
    requireConversation(conversationInteger(sessionVersion, 1) && conversationId(payload.investigation_id) && validConversationContent(payload.question));
    const investigationKey = `investigation:${payload.investigation_id}`;
    exact(preconditions, [investigationKey, sessionKey].sort().join(",")); requireConversation(preconditions[investigationKey] === 0);
    return {schema_version: 2, command_id: obj.command_id, expected_head: obj.expected_head,
      preconditions: {[sessionKey]: sessionVersion, [investigationKey]: 0}, type: "investigation.create",
      payload: {session_id: payload.session_id, investigation_id: payload.investigation_id, question: payload.question}};
  }
  requireConversation(obj.type === "message.append" && conversationInteger(sessionVersion, 1) && sessionVersion < Number.MAX_SAFE_INTEGER);
  const routed = "routing_focus_version" in payload;
  exact(payload, routed ? "content,message_id,routing_focus_version,session_id" : "content,message_id,session_id");
  requireConversation(conversationId(payload.message_id) && validConversationContent(payload.content));
  const messageKey = `message:${payload.message_id}`;
  const routingPrecondition: Record<string, number> = {};
  if (routed) {
    requireConversation(conversationInteger(payload.routing_focus_version) && preconditions[`session_focus:${payload.session_id}`] === payload.routing_focus_version);
    routingPrecondition[`session_focus:${payload.session_id}`] = payload.routing_focus_version;
  }
  exact(preconditions, [messageKey, sessionKey, ...Object.keys(routingPrecondition)].sort().join(",")); requireConversation(preconditions[messageKey] === 0);
  return {schema_version: 2, command_id: obj.command_id, expected_head: obj.expected_head,
    preconditions: {[sessionKey]: sessionVersion, [messageKey]: 0, ...routingPrecondition}, type: "message.append",
    payload: {session_id: payload.session_id, message_id: payload.message_id, content: payload.content,
      ...(routed ? {routing_focus_version: payload.routing_focus_version as number} : {})}};
}
export async function prepareFocusCommand(info: ConversationInfo, session: ConversationSession, target: ConversationInvestigation | null,
  commandId = crypto.randomUUID()): Promise<PendingConversation> {
  requireConversation(session.focus && (!target || target.session === session.id) && session.focus.investigation !== (target?.id ?? null),
    "Choose another message destination in the open session.");
  const command = parseCommand({schema_version:2, command_id:commandId, expected_head:info.head, type:"session.set_focus",
    preconditions:{[`session:${session.id}`]:session.version, [`session_focus:${session.id}`]:session.focus.version,
      ...(target ? {[`investigation:${target.id}`]:target.version} : {})},
    payload:{session_id:session.id, investigation_id:target?.id ?? null}},session.version);
  return retainPreparedCommand(info,session.version,command);
}
export async function prepareTopicCommand(info: ConversationInfo, session: ConversationSession, message: ConversationMessage,
  version: number, label: string | null, commandId = crypto.randomUUID()): Promise<PendingConversation> {
  requireConversation(session.messageTopics && message.session === session.id && message.insertionVersion <= session.version);
  return retainPreparedCommand(info, session.version, parseCommand({schema_version:2, command_id:commandId,
    expected_head:info.head, type:"message.set_topic", payload:{session_id:session.id,message_id:message.id,label},
    preconditions:{[`session:${session.id}`]:session.version,[`message:${message.id}`]:1,[`message_topic:${message.id}`]:version}},session.version));
}
export async function prepareConversationCommand(info: ConversationInfo, session: ConversationSession | string, content?: string,
  ids = {command: crypto.randomUUID(), message: crypto.randomUUID()}): Promise<PendingConversation> {
  const create = typeof session === "string", id = create ? session : session.id, version = create ? 0 : session.version;
  const focus = typeof session === "string" ? undefined : session.focus;
  const command = parseCommand({schema_version: 2, command_id: ids.command, expected_head: info.head,
    preconditions: {[`session:${id}`]: version, ...(!create ? {[`message:${ids.message}`]: 0} : {}), ...(focus ? {[`session_focus:${id}`]:focus.version} : {})},
    type: create ? "session.create" : "message.append",
    payload: {session_id: id, ...(!create ? {message_id: ids.message, content} : {}), ...(focus ? {routing_focus_version:focus.version} : {})}}, version);
  const pending = await retainPreparedCommand(info, version, command);
  return focus ? {...pending, routingInvestigation: focus.investigation} : pending;
}
async function retainPreparedCommand(info: ConversationInfo, version: number, command: ConversationCommand): Promise<PendingConversation> {
  requireConversation(conversationInteger(info.sequence) && info.sequence < Number.MAX_SAFE_INTEGER);
  const requestJson = conversationCanonical(command);
  requireConversation(conversationBytes(requestJson) <= 256 * 1024, "This message exceeds the supported command size. Nothing was sent.");
  return {format: 1, generation: info.generation, storeSchema: info.schema_version, observedSequence: info.sequence,
    sessionVersion: version, command, requestJson, requestHash: await conversationSha(requestJson)};
}
export async function prepareInvestigationCommand(info: ConversationInfo, session: ConversationSession, id: string, question: string,
  commandId = crypto.randomUUID()): Promise<PendingConversation> {
  const command = parseCommand({schema_version: 2, command_id: commandId, expected_head: info.head,
    preconditions: {[`session:${session.id}`]: session.version, [`investigation:${id}`]: 0}, type: "investigation.create",
    payload: {session_id: session.id, investigation_id: id, question}}, session.version);
  return retainPreparedCommand(info, session.version, command);
}
export async function prepareEpisodeFollowup(info: ConversationInfo, episode: EpisodeSnapshot, question: string,
  ids = {command: crypto.randomUUID(), followup: crypto.randomUUID()}): Promise<PendingConversation> {
  requireConversation(info.generation === episode.generation && info.head === episode.head && episode.action.status === "pending",
    "Refresh this episode before recording its follow-up. A pending authored action is required.");
  const command = parseCommand({schema_version: 2, command_id: ids.command, expected_head: episode.head,
    preconditions: {[`session:${episode.session}`]: episode.sessionVersion, [`investigation:${episode.investigation.id}`]: episode.investigation.version,
      [`episode_action:${episode.investigation.id}`]: episode.actionVersion}, type: "episode.record_followup_question",
    payload: {session_id: episode.session, investigation_id: episode.investigation.id, followup_id: ids.followup, question}}, episode.sessionVersion);
  return {...await retainPreparedCommand(info, episode.sessionVersion, command), episodeBinding: {
    authorCommandId: episode.action.record.authorCommandId, sourceRecordId: episode.action.record.sourceRecordId}};
}
export async function prepareContextCommand(info: ConversationInfo, session: ConversationSession, investigation: ConversationInvestigation,
  messages: ConversationMessage[], id: string, route: PreparationRoute, maxSourceBytes: number, maxOutputTokens: number,
  commandId = crypto.randomUUID()): Promise<PendingConversation> {
  requireConversation(investigation.session === session.id && messages.length >= 1 && messages.length <= 16 &&
    messages.every(message => message.session === session.id && message.version === 1 && message.insertionVersion <= session.version && validConversationContent(message.content)) &&
    new Set(messages.map(message => message.id)).size === messages.length,
    "Choose between 1 and 16 distinct retained messages from the open session.");
  requireConversation(messages.reduce((size, message) => size + conversationBytes(message.content), 0) <= maxSourceBytes,
    "The selected complete messages exceed the source-byte limit. Increase the limit or select fewer messages.");
  const command = parseCommand({schema_version: 2, command_id: commandId, expected_head: info.head,
    preconditions: {[`session:${session.id}`]: session.version, [`investigation:${investigation.id}`]: investigation.version,
      [`research_context:${id}`]: 0, ...Object.fromEntries(messages.map(message => [`message:${message.id}`, 1]))}, type: "context.retain",
    payload: {context_id: id, investigation_id: investigation.id, message_ids: messages.map(message => message.id),
      inventory_grant_ids: [], include_scientific_head: false, route, max_source_bytes: maxSourceBytes, max_output_tokens: maxOutputTokens,
      ordered_ids: [], pinned_ids: [], excluded_ids: []}}, session.version);
  return retainPreparedCommand(info, session.version, command);
}
export async function parsePendingConversation(raw: string): Promise<PendingConversation> {
  requireConversation(conversationBytes(raw) <= 1024 * 1024, "The saved command is unreadable. Keep it for recovery; nothing will be sent.");
  const obj = conversationObject(JSON.parse(raw));
  exact(obj, ["command", "format", "generation", "observedSequence", "requestHash", "requestJson", "sessionVersion", "storeSchema",
    ...(obj.rejection === undefined ? [] : ["rejection"]), ...(obj.episodeBinding === undefined ? [] : ["episodeBinding"]),
    ...(obj.routingInvestigation === undefined ? [] : ["routingInvestigation"])].sort().join(","));
  requireConversation(obj.format === 1 && conversationId(obj.generation) && conversationInteger(obj.storeSchema, 1) &&
    conversationInteger(obj.observedSequence) && obj.observedSequence < Number.MAX_SAFE_INTEGER && conversationInteger(obj.sessionVersion) &&
    typeof obj.requestJson === "string" && conversationHash(obj.requestHash));
  const command = parseCommand(obj.command, obj.sessionVersion), canonical = conversationCanonical(command);
  let episodeBinding: PendingConversation["episodeBinding"];
  if (command.type === "episode.record_followup_question") {
    const binding = conversationObject(obj.episodeBinding); exact(binding, "authorCommandId,sourceRecordId");
    requireConversation(conversationId(binding.authorCommandId) && (binding.sourceRecordId === null || conversationId(binding.sourceRecordId)));
    episodeBinding = {authorCommandId: binding.authorCommandId, sourceRecordId: binding.sourceRecordId};
  } else requireConversation(obj.episodeBinding === undefined);
  let routing: Pick<PendingConversation, "routingInvestigation"> = {};
  if (command.type === "message.append" && command.payload.routing_focus_version !== undefined) {
    requireConversation(obj.routingInvestigation === null || command.payload.routing_focus_version > 0 && conversationId(obj.routingInvestigation));
    routing = {routingInvestigation:obj.routingInvestigation};
  } else requireConversation(obj.routingInvestigation === undefined);
  requireConversation(canonical === obj.requestJson && conversationBytes(canonical) <= 256 * 1024 && await conversationSha(canonical) === obj.requestHash,
    "The saved command's exact request binding changed. Keep it for recovery; nothing will be sent.");
  let rejection: PendingConversation["rejection"];
  if (obj.rejection !== undefined) {
    const r = conversationObject(obj.rejection); exact(r, "category,status");
    requireConversation(r.status === 400 && r.category === "invalid" || r.status === 404 && r.category === "not_found" || r.status === 409 && r.category === "conflict");
    rejection = r as unknown as NonNullable<PendingConversation["rejection"]>;
  }
  return {format: 1, generation: obj.generation, storeSchema: obj.storeSchema, observedSequence: obj.observedSequence,
    sessionVersion: obj.sessionVersion, command, requestJson: canonical, requestHash: obj.requestHash, ...(rejection ? {rejection} : {}),
    ...(episodeBinding ? {episodeBinding} : {}), ...routing};
}
export function parseConversationReceipt(value: unknown, pending: PendingConversation): ConversationReceipt {
  const obj = conversationObject(value), outcome = conversationObject(obj.outcome), command = pending.command;
  if (command.type === "message.set_topic") {
    const {session_id,message_id,label} = command.payload, target = `message_topic:${message_id}`, version = command.preconditions[target] + 1;
    exact(obj, "command_id,head,outcome,request_hash,sequence");
    exact(outcome,"author,entity_key,label,message_id,previous_command_id,session_id,source_bytes,source_sha256,status,version");
    requireConversation(obj.command_id === command.command_id && obj.request_hash === pending.requestHash && obj.sequence === pending.observedSequence + 1 &&
      conversationHash(obj.head) && obj.head !== command.expected_head && outcome.entity_key === target && outcome.version === version &&
      outcome.session_id === session_id && outcome.message_id === message_id && outcome.author === "owner" && outcome.label === label &&
      outcome.status === (label === null ? "dismissed" : "active") && conversationHash(outcome.source_sha256) &&
      conversationInteger(outcome.source_bytes,1) && outcome.source_bytes <= 65_536 &&
      (version === 1 ? outcome.previous_command_id === null : conversationId(outcome.previous_command_id) && outcome.previous_command_id !== command.command_id));
    return {command_id:command.command_id,request_hash:pending.requestHash,sequence:obj.sequence as number,head:obj.head,
      outcome:{entity_key:target,version,session_id,message_id,author:"owner",label,status:label===null?"dismissed":"active",
        previous_command_id:outcome.previous_command_id as string|null,source_bytes:outcome.source_bytes,source_sha256:outcome.source_sha256}};
  }
  const append = command.type === "message.append", context = command.type === "context.retain", followup = command.type === "episode.record_followup_question";
  const target = command.type === "session.create" ? `session:${command.payload.session_id}` :
    command.type === "session.set_focus" ? `session_focus:${command.payload.session_id}` :
    command.type === "message.append" ? `message:${command.payload.message_id}` :
    command.type === "investigation.create" ? `investigation:${command.payload.investigation_id}` :
    followup ? `episode_followup:${command.payload.followup_id}` : `research_context:${command.payload.context_id}`;
  const focus = command.type === "session.set_focus", routed = append && command.payload.routing_focus_version !== undefined;
  const expectedVersion = focus ? command.preconditions[target] + 1 : 1;
  exact(obj, "command_id,head,outcome,request_hash,sequence"); exact(outcome, focus ? "entity_key,investigation_id,previous_investigation_id,session_id,version" : context ?
    "delivery,dispatch_authorized,entity_key,manifest_sha256,request_sha256,status,version" : followup ? "author_command_id,entity_key,investigation_id,version" :
    routed ? "entity_key,routing_focus_version,routing_investigation_id,session_version,version" :
    append ? "entity_key,session_version,version" : "entity_key,version");
  requireConversation(obj.command_id === pending.command.command_id && obj.request_hash === pending.requestHash &&
    obj.sequence === pending.observedSequence + 1 && conversationHash(obj.head) && obj.head !== pending.command.expected_head &&
    outcome.entity_key === target && outcome.version === expectedVersion && (!append || outcome.session_version === pending.sessionVersion + 1) &&
    (!focus || outcome.session_id === command.payload.session_id && outcome.investigation_id === command.payload.investigation_id &&
      (outcome.previous_investigation_id === null || expectedVersion > 1 && conversationId(outcome.previous_investigation_id))) &&
    (!routed || outcome.routing_focus_version === command.payload.routing_focus_version && outcome.routing_investigation_id === pending.routingInvestigation) &&
    (!followup || outcome.investigation_id === command.payload.investigation_id &&
      conversationId(outcome.author_command_id) && outcome.author_command_id === pending.episodeBinding?.authorCommandId) &&
    (!context || conversationHash(outcome.request_sha256) && conversationHash(outcome.manifest_sha256) && outcome.status === "retained_unsent" &&
      outcome.delivery === "not_attempted" && outcome.dispatch_authorized === false),
    "The receipt does not match the saved command, request, target or versions. The command remains unresolved.");
  return {command_id: String(obj.command_id), request_hash: String(obj.request_hash), sequence: obj.sequence as number, head: obj.head,
    outcome: {entity_key: target, version: expectedVersion, ...(append ? {session_version: outcome.session_version as number} : {}),
      ...(focus ? {session_id:command.payload.session_id, investigation_id:command.payload.investigation_id, previous_investigation_id:outcome.previous_investigation_id as string | null} : {}),
      ...(routed ? {routing_focus_version:command.payload.routing_focus_version, routing_investigation_id:pending.routingInvestigation} : {}),
      ...(followup ? {investigation_id: outcome.investigation_id as string, author_command_id: outcome.author_command_id as string} : {}), ...(context ? {
      request_sha256: outcome.request_sha256 as string, manifest_sha256: outcome.manifest_sha256 as string,
      status: "retained_unsent" as const, delivery: "not_attempted" as const, dispatch_authorized: false as const} : {})}};
}
/** All mutation/recovery methods must hold CONVERSATION_LOCK across their work. */
export class ConversationJournal {
  readonly storage: ConversationStorage;
  constructor(storage: ConversationStorage) { this.storage = storage; }
  async read(): Promise<PendingConversation | null> {
    const raw = this.storage.getItem(CONVERSATION_PENDING_KEY); return raw === null ? null : parsePendingConversation(raw);
  }
  async stage(pending: PendingConversation): Promise<void> {
    requireConversation(this.storage.getItem(CONVERSATION_PENDING_KEY) === null, "Resolve the saved command before recording another message.");
    const raw = JSON.stringify(pending); await parsePendingConversation(raw);
    this.storage.setItem(CONVERSATION_PENDING_KEY, raw);
    requireConversation(this.storage.getItem(CONVERSATION_PENDING_KEY) === raw, "The browser could not retain the exact command. Nothing was sent.");
  }
  async assertCurrent(pending: PendingConversation): Promise<void> {
    const retained = await this.read();
    requireConversation(retained && JSON.stringify(retained) === JSON.stringify(pending), "The saved command changed in another page. Nothing further was sent.");
  }
  async reject(pending: PendingConversation, rejection: NonNullable<PendingConversation["rejection"]>): Promise<PendingConversation> {
    await this.assertCurrent(pending); const value = {...pending, rejection}, raw = JSON.stringify(value);
    this.storage.setItem(CONVERSATION_PENDING_KEY, raw);
    requireConversation(this.storage.getItem(CONVERSATION_PENDING_KEY) === raw, "The rejection could not be saved. Resolve the original command before continuing.");
    return value;
  }
  async finish(pending: PendingConversation, resolution: ConversationReceipt | "acknowledged-rejection"): Promise<void> {
    await this.assertCurrent(pending);
    if (resolution === "acknowledged-rejection") requireConversation(pending.rejection);
    else parseConversationReceipt(resolution, pending);
    const auditKey = `onesesh.rust-conversation.resolved.v1:${pending.command.command_id}`;
    const audit = JSON.stringify({pending, resolution});
    this.storage.setItem(auditKey, audit);
    requireConversation(this.storage.getItem(auditKey) === audit, "The command evidence could not be retained. The pending command is preserved.");
    this.storage.removeItem(CONVERSATION_PENDING_KEY);
    requireConversation(this.storage.getItem(CONVERSATION_PENDING_KEY) === null, "The command remains saved. Check its receipt before continuing.");
  }
}
