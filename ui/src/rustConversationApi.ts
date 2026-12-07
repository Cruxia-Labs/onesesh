import {episodeForecast, type ForecastSnapshot} from "./episodeForecast.ts";
import {parseMessageTopic, type MessageTopic} from "./messageTopic.ts";
import {parseDirectorProposal, type DirectorProposal} from "./directorProposal.ts";
import {episodeWorkbench, type EpisodeSnapshot} from "./episodeWorkbench.ts";
import {episodeRecordList, episodeRecordDetail, episodeOpenReview, type EpisodeEvidenceBinding} from "./episodeRecords.ts";
import {readChildReturn} from "./childReturnEvidence.ts";
import {fetchEpisodeEvidence} from "./episodeEvidence.ts";
import {episodeProgress, exactExecution, type EpisodeProgress} from "./episodeProgress.ts";
import {parseOlmoSetupProgress, type OlmoSetupProgress} from "./olmoSetupProgress.ts";
import {checkpointGrantId, CHECKPOINT_PACKET_LIMIT, parseCheckpointEvidence, verifyCheckpointSelection} from "./olmoCheckpointEvidence.ts";
import {captureStreamId, capturePageId, captureStream, capturePage, selectedMessage, type CaptureCoverage, type CapturedPageView} from "./codexCapture.ts";
import {
  ConversationJournal, CONVERSATION_LOCK, conversationId, conversationObject, parseConversationInfo, parseConversationSession,
  parseConversationMessage, parseConversationPage, parseConversationReceipt, prepareConversationCommand, requireConversation,
  conversationHash, conversationInteger, validConversationContent, parseConversationReceiptReference,
  parseSessionFocus, prepareFocusCommand, prepareTopicCommand, type SessionFocusRead,
  parseConversationInvestigation, prepareInvestigationCommand, prepareContextCommand, prepareEpisodeFollowup, conversationCommandSession, conversationCanonical,
  sameConversationGeneration, type ConversationInfo, type ConversationSession, type ConversationPage,
  type ConversationReceipt, type PendingConversation, type ConversationInvestigation, type ConversationMessage, type PreparationRoute,
} from "./rustConversation.ts";
import {parseRustContext, type RustContext} from "./rustContext.ts";
import {historyCursor, historyPath, readHistoryPage, type MessageView, type MessageHistory, type HistoryDirection} from "./sessionMessageHistory.ts";

export class ConversationHttpError extends Error {
  readonly status: number;
  readonly category: string | null;
  constructor(status: number, category: string | null) {
    super(status === 401 || status === 403 ? "Access was denied. Reconnect with a valid session token." :
      status === 404 ? "This retained record was not found in the connected lab." :
      status === 409 ? "The lab rejected a conflict. The saved command has not been replaced." : "The lab could not complete this request.");
    this.name = "ConversationHttpError"; this.status = status; this.category = category;
  }
}
export function conversationError(error: unknown): string {
  return error instanceof Error && error.name !== "TypeError" && error.name !== "AbortError" ? error.message :
    "The lab could not be reached. Any saved command remains unresolved; check its receipt before continuing.";
}
const RESPONSE_LIMIT = 48 * 1024 * 1024; // Bounded escaped request and manifest, matching the existing context inspector.
export type ConversationFetch = (input: string, init: RequestInit) => Promise<Response>;
function episodePath(episode: EpisodeSnapshot) {
  requireConversation(conversationId(episode.session) && conversationId(episode.investigation.id) &&
    episode.investigation.session === episode.session && conversationId(episode.generation) && conversationHash(episode.head));
  return `/v2/sessions/${episode.session}/investigations/${episode.investigation.id}`;
}
async function boundedJson(response: Response, signal: AbortSignal): Promise<unknown> {
  signal.throwIfAborted();
  requireConversation(/^application\/json(?:\s*;|$)/i.test(response.headers.get("content-type") ?? ""), "The lab returned an unsupported response format.");
  const length = response.headers.get("content-length");
  requireConversation(!length || /^\d+$/.test(length) && Number(length) <= RESPONSE_LIMIT, "The retained response is too large. Nothing was confirmed.");
  const reader = response.body?.getReader(); requireConversation(reader, "The lab returned an empty response.");
  const cancel = () => { void reader.cancel(signal.reason).catch(() => {}); };
  signal.addEventListener("abort", cancel, {once: true});
  let bytes = 0, text = ""; const decoder = new TextDecoder("utf-8", {fatal: true});
  try {
    while (true) {
      const part = await reader.read(); signal.throwIfAborted(); if (part.done) break;
      bytes += part.value.byteLength; requireConversation(bytes <= RESPONSE_LIMIT, "The retained response is too large. Nothing was confirmed.");
      text += decoder.decode(part.value, {stream: true});
    }
    return JSON.parse(text + decoder.decode());
  } catch (error) { await reader.cancel().catch(() => {}); throw error; }
  finally { signal.removeEventListener("abort", cancel); reader.releaseLock(); }
}
export interface ConversationRead { info: ConversationInfo; session: ConversationSession; page: ConversationPage }
export interface InvestigationPage {
  head: string; items: ConversationInvestigation[]; next: string | null;
}
export type ContextListItem =
  | {accessible: false; sequence: number}
  | {accessible: true; sequence: number; id: string; route: PreparationRoute; requestBytes: number; manifestBytes: number};
export interface ContextPage {
  generation: string; session: string; investigation: string; head: string; items: ContextListItem[]; next: number | null;
}
const CONTEXT_PAGE_SIZE = 10;
function contextListPath(session: string, investigation: string) {
  requireConversation(conversationId(session) && conversationId(investigation));
  return `/v2/sessions/${session}/investigations/${investigation}/contexts`;
}
export type ReceiptInspection = {kind: "found"; commandId: string; sequence: number} | {kind: "unresolved"};
export type ConversationResolution =
  | {kind: "committed"; receipt: ConversationReceipt; pending: PendingConversation; context?: RustContext; focus?: SessionFocusRead; followupContent?: "verified" | "unavailable"}
  | {kind: "rejected"; pending: PendingConversation}
  | {kind: "unresolved"; pending: PendingConversation; message: string; notFound?: boolean};
export type ConversationLock = <T>(operation: () => Promise<T>) => Promise<T>;
export const browserConversationLock: ConversationLock = async operation => {
  requireConversation(typeof navigator !== "undefined" && navigator.locks, "This browser cannot coordinate safe recording across tabs. Reading remains available.");
  return navigator.locks.request(CONVERSATION_LOCK, {mode: "exclusive", ifAvailable: true}, async lock => {
    requireConversation(lock, "Another page is recording or checking a command. Wait for it to finish, then refresh.");
    return operation();
  });
};
/** Token stays in memory. Reads never create a command or POST. No operation retries a POST. */
export class RustConversationClient {
  private readonly token: string;
  private readonly transport: ConversationFetch;
  private readonly requestDeadlineMs: number;
  constructor(token: string, transport?: ConversationFetch, requestDeadlineMs = 15_000) {
    requireConversation(Number.isSafeInteger(requestDeadlineMs) && requestDeadlineMs > 0 && requestDeadlineMs <= 60_000);
    this.token = token; this.requestDeadlineMs = requestDeadlineMs;
    // Browser fetch is a Web IDL method: never invoke it with this client as its receiver.
    this.transport = transport ?? ((input, init) => globalThis.fetch(input, init));
  }
  private async request(path: string, signal: AbortSignal, body?: string, onHeaders?: (headers: Headers) => void): Promise<unknown> {
    signal.throwIfAborted();
    requireConversation(this.token.length > 0 && !/[\r\n]/.test(this.token), "Enter the token for this private lab.");
    const controller = new AbortController();
    const abort = () => controller.abort(signal.reason);
    signal.addEventListener("abort", abort, {once: true});
    let rejectAbort: () => void = () => {};
    const aborted = new Promise<never>((_resolve, reject) => {
      rejectAbort = () => reject(controller.signal.reason);
      controller.signal.addEventListener("abort", rejectAbort, {once: true});
    });
    const timer = setTimeout(() => controller.abort(new Error(
      "The lab did not finish this request in time. Any saved command remains unresolved; check its receipt before continuing.")), this.requestDeadlineMs);
    try {
      // The race bounds even an injected transport that fails to observe AbortSignal.
      return await Promise.race([this.requestOnce(path, controller.signal, body, onHeaders), aborted]);
    } finally {
      clearTimeout(timer); signal.removeEventListener("abort", abort); controller.signal.removeEventListener("abort", rejectAbort);
    }
  }
  private async requestOnce(path: string, signal: AbortSignal, body?: string, onHeaders?: (headers: Headers) => void): Promise<unknown> {
    signal.throwIfAborted();
    const response = await this.transport(path, {method: body === undefined ? "GET" : "POST", signal,
      headers: {Authorization: `Bearer ${this.token}`, Accept: "application/json", ...(body === undefined ? {} : {"Content-Type": "application/json"})},
      ...(body === undefined ? {} : {body}), credentials: "omit", cache: "no-store", redirect: "error"});
    if (!response.ok) {
      let category: string | null = null;
      try { const error = conversationObject(await boundedJson(response, signal)); category = typeof error.error === "string" ? error.error : null; } catch { /* Unknown format cannot prove rejection. */ }
      throw new ConversationHttpError(response.status, category);
    }
    onHeaders?.(response.headers);
    return boundedJson(response, signal);
  }
  async info(signal: AbortSignal): Promise<ConversationInfo> { return parseConversationInfo(await this.request("/v2/info", signal)); }
  async readCodexCapture(connection: ConversationInfo, session: string, investigation: string, signal: AbortSignal,
    earlierThan?: Extract<CaptureCoverage, {kind: "available"}>): Promise<CaptureCoverage> {
    const id = await captureStreamId(session, investigation);
    const before = await this.info(signal);
    sameConversationGeneration(before, connection);
    requireConversation(before.sequence >= connection.sequence && (before.sequence !== connection.sequence || before.head === connection.head));
    const readRow = (kind: string, key: string) => this.request(`/v2/entities/${encodeURIComponent(kind + ":" + key)}`, signal);
    let streamRow: unknown, absent: "missing" | "unavailable" | undefined;
    try { streamRow = await readRow("codex_capture_stream", id); }
    catch (error) {
      if (!(error instanceof ConversationHttpError) || error.status !== 404) throw error;
      absent = error.category === "not_found" ? "missing" : "unavailable";
    }
    let result: CaptureCoverage;
    if (absent) result = {kind: absent};
    else {
      const stream = captureStream(streamRow, id, session, investigation);
      const cursor = earlierThan ? earlierThan.page.previous : stream.cursor;
      const version = earlierThan ? earlierThan.page.version - 1 : stream.version;
      requireConversation(cursor !== null && (!earlierThan || earlierThan.generation === before.generation
        && earlierThan.session === session && earlierThan.investigation === investigation
        && earlierThan.stream.id === stream.id && earlierThan.stream.cursor === stream.cursor
        && earlierThan.stream.lastCommand === stream.lastCommand && earlierThan.stream.version === stream.version),
      "Capture advanced. Read the latest page before opening an earlier one.");
      const pageId = await capturePageId(id, cursor);
      const page = capturePage(await readRow("codex_capture_page", pageId), pageId, stream, session, investigation, cursor, version);
      result = {kind: "available", generation: before.generation, session, investigation, stream, page, head: before.head, sequence: before.sequence};
    }
    const after = await this.info(signal);
    sameConversationGeneration(after, before);
    requireConversation(before.head === after.head && before.sequence === after.sequence,
      "The ledger changed during this read. Refresh capture coverage.");
    signal.throwIfAborted();
    return result;
  }
  async readOlmoSetupProgress(connection: ConversationInfo, signal: AbortSignal): Promise<OlmoSetupProgress | null> {
    const before = await this.info(signal);
    sameConversationGeneration(before, connection);
    requireConversation(before.sequence >= connection.sequence && (before.sequence !== connection.sequence || before.head === connection.head),
      "The lab no longer matches the connected ledger. Reconnect before reading setup.");
    let result: OlmoSetupProgress | null;
    try {
      result = parseOlmoSetupProgress(await this.request("/v2/provisioning/olmo/setup-progress", signal), before);
    } catch (error) {
      if (!(error instanceof ConversationHttpError) || error.status !== 404) throw error;
      result = null;
    }
    const after = await this.info(signal);
    sameConversationGeneration(after, before);
    requireConversation(after.sequence === before.sequence && after.head === before.head,
      "The ledger changed during the setup read. Refresh to see one complete snapshot.");
    signal.throwIfAborted();
    return result;
  }
  async inspectReceiptReference(raw: string, signal: AbortSignal): Promise<ReceiptInspection> {
    const reference = parseConversationReceiptReference(raw);
    const before = await this.info(signal);
    sameConversationGeneration(before, reference);
    requireConversation(before.sequence >= reference.observed_sequence &&
      (before.sequence !== reference.observed_sequence || before.head === reference.expected_head),
      "The connected lab does not match the saved reference.");
    let receipt: Record<string, unknown> | undefined;
    try {
      receipt = conversationObject(await this.request(`/v2/receipts/${encodeURIComponent(reference.command_id)}`, signal));
    } catch (error) {
      if (!(error instanceof ConversationHttpError && error.status === 404 && error.category === "not_found")) throw error;
    }
    const after = await this.info(signal);
    sameConversationGeneration(after, reference);
    requireConversation(after.sequence > before.sequence || (after.sequence === before.sequence && after.head === before.head));
    if (!receipt) return {kind: "unresolved"};
    const sequence = reference.observed_sequence + 1;
    requireConversation(receipt.command_id === reference.command_id && receipt.request_hash === reference.request_hash &&
      receipt.sequence === sequence && sequence <= after.sequence && conversationHash(receipt.head) &&
      receipt.head !== reference.expected_head && (sequence !== after.sequence || receipt.head === after.head),
      "The retained receipt does not match this reference.");
    return {kind: "found", commandId: reference.command_id, sequence};
  }
  async readSession(expected: ConversationInfo, id: string, after: number, signal: AbortSignal): Promise<ConversationRead> {
    requireConversation(conversationId(id), "Enter a session ID using letters, numbers, underscores or hyphens.");
    const before = await this.info(signal); sameConversationGeneration(before, expected);
    const session = parseConversationSession(await this.request(`/v2/entities/${encodeURIComponent(`session:${id}`)}`, signal), id);
    const capability = {header: null as string | null};
    const page = parseConversationPage(await this.request(`/v2/sessions/${encodeURIComponent(id)}/messages?after=${after}&limit=20`, signal,
      undefined, headers => {
        capability.header = headers.get("X-1sesh-Session-Focus");
        if (headers.get("X-1sesh-Message-Views") === "1") session.messageViews = true;
        if (headers.get("X-1sesh-Recent-Message-Views") === "1") session.recentMessageViews = true;
        if (headers.get("X-1sesh-Message-Topics") === "1") session.messageTopics = true;
        if (headers.get("X-1sesh-Director-Proposals") === "1") session.directorProposals = true;
      }), id, after);
    requireConversation(capability.header === null || capability.header === "1" || capability.header === "unset",
      "The lab returned an unsupported message-routing capability.");
    const focus = capability.header === "1" ? await this.focus(id, signal) :
      capability.header === "unset" ? {version: 0, investigation: null, origin: null} : undefined;
    requireConversation(page.items.every(message => !message.routing || focus && (message.routing.version < focus.version ||
      message.routing.version === focus.version && message.routing.investigation === focus.investigation)),
      "Retained messages disagree with the session routing history. Refresh the session.");
    if (focus) session.focus = focus;
    const info = await this.info(signal); sameConversationGeneration(info, expected);
    requireConversation(info.sequence >= before.sequence && page.nextCursor <= info.sequence);
    requireConversation(!focus?.origin || focus.origin.sequence <= info.sequence && (focus.origin.sequence !== info.sequence || focus.origin.head === info.head));
    // An append racing the entity read is not represented as a complete snapshot.
    requireConversation(page.items.every(item => item.insertionVersion <= session.version), "The session changed while reading. Refresh to read its current messages.");
    signal.throwIfAborted(); return {info, session, page};
  }
  async readMessageHistory(expected: ConversationInfo, session: ConversationSession, view: MessageView, signal: AbortSignal,
    previous?: MessageHistory, direction: HistoryDirection = previous?.direction ?? "oldest") {
    requireConversation(session.messageViews, "This lab has no investigation-filtered history.");
    if (direction === "latest") requireConversation(session.recentMessageViews, "This lab does not support reading the latest filtered messages.");
    const before = await this.info(signal);
    sameConversationGeneration(before, expected);
    if (previous) sameConversationGeneration(before, {generation:previous.generation, schema_version:expected.schema_version});
    const history = readHistoryPage(await this.request(historyPath(session.id, view, 20, previous, direction), signal),
      before.generation, session.id, view, 20, previous, direction);
    const actual = parseConversationSession(await this.request(`/v2/entities/${encodeURIComponent("session:"+session.id)}`, signal), session.id);
    const info = await this.info(signal);
    sameConversationGeneration(info, before);
    requireConversation(info.sequence >= before.sequence && before.sequence >= expected.sequence && historyCursor(history) <= info.sequence &&
      (before.sequence !== expected.sequence || before.head === expected.head) && (info.sequence !== before.sequence || info.head === before.head) &&
      (previous || before.head !== info.head || history.snapshot === before.head) &&
      history.items.every(message => message.insertionVersion <= actual.version),
      "The displayed messages do not match the session snapshot.");
    return {info, history, sessionVersion: actual.version};
  }
  private async focus(session: string, signal: AbortSignal): Promise<SessionFocusRead> {
    return parseSessionFocus(await this.request(`/v2/sessions/${encodeURIComponent(session)}/focus`, signal), session);
  }
  async readMessageTopic(generation: string, message: ConversationMessage, signal: AbortSignal, commandId?: string): Promise<MessageTopic> {
    requireConversation(conversationId(message.session) && conversationId(message.id) && (commandId === undefined || conversationId(commandId)));
    const path = `/v2/sessions/${message.session}/messages/${message.id}/topic`;
    const raw = await this.request(commandId === undefined ? path : path + "?command_id=" + encodeURIComponent(commandId), signal);
    return parseMessageTopic(raw,generation,message,commandId);
  }
  async latestDirectorProposal(generation:string,message:ConversationMessage,signal:AbortSignal,investigation?:string):Promise<DirectorProposal|null> {
    requireConversation(conversationId(message.session) && conversationId(message.id) && (investigation===undefined || conversationId(investigation)));
    const path = `/v2/sessions/${message.session}/messages/${message.id}/director-proposal`;
    let raw:unknown;
    try { raw=await this.request(path+(investigation?"?investigation_id="+encodeURIComponent(investigation):""),signal); }
    catch (error) {
      if (error instanceof ConversationHttpError && error.status===404 && error.category==="not_found") return null;
      throw error;
    }
    return parseDirectorProposal(raw,generation,message,investigation);
  }
  private async investigation(id: string, session: string, signal: AbortSignal): Promise<ConversationInvestigation> {
    requireConversation(conversationId(id) && conversationId(session));
    return parseConversationInvestigation(await this.request(`/v2/entities/${encodeURIComponent(`investigation:${id}`)}`, signal), id, session);
  }
  async readInvestigation(expected: ConversationInfo, session: ConversationSession, id: string, signal: AbortSignal): Promise<ConversationInvestigation> {
    const before = await this.info(signal); sameConversationGeneration(before, expected);
    const value = await this.investigation(id, session.id, signal);
    const after = await this.info(signal); sameConversationGeneration(after, expected);
    requireConversation(after.sequence >= before.sequence); signal.throwIfAborted(); return value;
  }
  async listInvestigations(expected: ConversationInfo, session: string, signal: AbortSignal,
    previous?: InvestigationPage): Promise<InvestigationPage> {
    requireConversation(conversationId(session) && (!previous || (conversationId(previous.next) && conversationHash(previous.head))));
    const query = new URLSearchParams({limit: "20"});
    if (previous?.next) {query.set("after", previous.next); query.set("expected_head", previous.head);}
    const raw = conversationObject(await this.request(`/v2/sessions/${session}/investigations?${query}`, signal));
    requireConversation(raw.schema === "session-investigations/1" && raw.read_only === true &&
      raw.generation === expected.generation && raw.session_id === session && conversationHash(raw.head) &&
      (!previous || raw.head === previous.head) && Array.isArray(raw.items) && raw.items.length <= 20);
    let last = previous?.next ?? "";
    const items = raw.items.map(item => {
      const row = conversationObject(item);
      requireConversation(conversationId(row.investigation_id) && row.investigation_id > last &&
        validConversationContent(row.question) && conversationInteger(row.version, 1) &&
        (row.mode === "exploration" || row.mode === "planning" || row.mode === "execution"));
      last = row.investigation_id;
      return {id: last, session, version: row.version, question: row.question, mode: row.mode};
    });
    requireConversation(raw.next_cursor === null || (items.length === 20 && raw.next_cursor === last));
    signal.throwIfAborted();
    return {head: raw.head, items, next: raw.next_cursor === null ? null : last};
  }
  async readForecast(expected: ConversationInfo, session: ConversationSession, id: string, signal: AbortSignal): Promise<ForecastSnapshot> {
    requireConversation(conversationId(id) && conversationId(session.id));
    const raw = await this.request(`/v2/sessions/${encodeURIComponent(session.id)}/investigations/${encodeURIComponent(id)}/return`, signal);
    signal.throwIfAborted();
    return episodeForecast(raw, expected.generation, session.id, id);
  }
  async readEpisode(expected: ConversationInfo, session: Pick<ConversationSession, "id">, id: string, signal: AbortSignal, executionId?: string): Promise<EpisodeSnapshot> {
    requireConversation(conversationId(id) && conversationId(session.id) && (executionId === undefined || conversationId(executionId)));
    const raw = await this.request(`/v2/sessions/${encodeURIComponent(session.id)}/investigations/${encodeURIComponent(id)}/return`, signal);
    const value = await episodeWorkbench(raw, expected.generation, session.id, id);
    if (executionId !== undefined) {
      try {
        const projection = await this.request(`${episodePath(value)}/progress/executions/${executionId}`, signal);
        const scope = {generation: value.generation, head: value.head, session: value.session, investigation: id};
        value.selectedExecution = {status: "available", id: executionId, value: exactExecution(projection, scope, executionId)};
      } catch (error) {
        signal.throwIfAborted();
        if (error instanceof ConversationHttpError && (error.status === 401 || error.status === 403)) throw error;
        value.selectedExecution = {status: "unavailable", id: executionId,
          reason: error instanceof ConversationHttpError && error.status === 404 ? "missing" : "unmatched"};
      }
    }
    signal.throwIfAborted(); return value;
  }
  async readProgressPage(previous: EpisodeProgress, signal: AbortSignal): Promise<EpisodeProgress> {
    const cursor = previous.nextCursor;
    requireConversation(previous.hasMore && cursor && conversationId(previous.session) && conversationId(previous.investigation));
    const query = new URLSearchParams({generation: cursor.generation, expected_head: cursor.head, after_execution_id: cursor.after_execution_id});
    const raw = await this.request(`/v2/sessions/${encodeURIComponent(previous.session)}/investigations/${encodeURIComponent(previous.investigation)}/progress?${query}`, signal);
    const result = episodeProgress(raw, previous, cursor.after_execution_id);
    requireConversation(result.status === "available", "The work page does not match this episode snapshot. Refresh the episode before reading again.");
    signal.throwIfAborted(); return result.value;
  }
  private async recordRead(path: string, signal: AbortSignal) {
    try { return await this.request(path, signal); }
    catch (error) {
      if (error instanceof ConversationHttpError && error.status === 409) {
        throw new Error("The episode snapshot changed or the read is unavailable. Read the current episode again.");
      }
      throw error;
    }
  }
  async readScientificRecords(episode: EpisodeSnapshot, offset: number, signal: AbortSignal) {
    requireConversation(Number.isSafeInteger(offset) && offset >= 0 && offset <= 256);
    const limit = 16;
    const query = new URLSearchParams({generation: episode.generation, expected_head: episode.head,
      offset: String(offset), limit: String(limit)});
    const value = await this.recordRead(`${episodePath(episode)}/records?${query}`, signal);
    signal.throwIfAborted();
    return episodeRecordList(value, {generation: episode.generation, session: episode.session,
      investigation: episode.investigation.id, expectedHead: episode.head, offset, limit});
  }
  async readScientificRecord(episode: EpisodeSnapshot, id: string, signal: AbortSignal) {
    requireConversation(conversationId(id));
    const query = new URLSearchParams({generation: episode.generation, expected_head: episode.head});
    const value = await this.recordRead(`${episodePath(episode)}/records/${id}?${query}`, signal);
    const record = await episodeRecordDetail(value, episode.investigation.id, id);
    signal.throwIfAborted(); return record;
  }
  async readCitedEvidence(episode: EpisodeSnapshot, id: string, binding: EpisodeEvidenceBinding, signal: AbortSignal) {
    requireConversation(conversationId(id) && conversationId(binding.grantId) && Number.isSafeInteger(binding.version) &&
      binding.version > 0 && conversationHash(binding.digest));
    const record = await this.readScientificRecord(episode, id, signal);
    requireConversation(record.citedEvidence.some(item => item.grantId === binding.grantId &&
      item.version === binding.version && item.digest === binding.digest), "The selected record does not cite that evidence.");
    return this.readBoundEvidence(episodePath(episode), episode, binding, signal);
  }
  async readSupervisedChildReturn(episode: EpisodeSnapshot, signal: AbortSignal) {
    const path = episodePath(episode);
    const value = await readChildReturn({session: episode.session, investigation: episode.investigation.id, generation: episode.generation}, {
      grant: async key => {
        try { return await this.request("/v2/entities/" + encodeURIComponent(key), signal); }
        catch (error) {
          if (error instanceof ConversationHttpError && error.status === 404) return null;
          throw error;
        }
      },
      context: id => this.contextOriginal(episode.generation, episode.session, episode.investigation.id, id, signal),
      receipt: id => this.request("/v2/receipts/" + id, signal),
      evidence: binding => this.readBoundEvidence(path, episode, binding, signal, true),
    });
    const current = await this.info(signal);
    requireConversation(current.generation === episode.generation && current.head === episode.head,
      "The episode changed. Refresh it to read the current supervised check.");
    signal.throwIfAborted();
    return value;
  }
  async readCheckpointEvidence(episode: EpisodeSnapshot, signal: AbortSignal) {
    const scope = episodePath(episode), inv = episode.investigation.id, grantId = await checkpointGrantId(inv);
    const key = "scientific_grant:" + grantId;
    let grant;
    try { grant = conversationObject(await this.request("/v2/entities/" + encodeURIComponent(key), signal)); }
    catch (error) {
      if (!(error instanceof ConversationHttpError) || error.status !== 404) throw error;
    }
    if (grant) {
      const data = conversationObject(grant.data);
      requireConversation(grant.kind === "scientific_grant" && grant.key === key && data.grant_id === grantId &&
        data.investigation_id === inv && typeof data.active === "boolean");
      if (grant.version === 1 && data.active && data.provider_disclosure === false) {
        requireConversation(conversationHash(data.artifact_sha256) && conversationInteger(data.size_bytes, 1) &&
          data.size_bytes <= CHECKPOINT_PACKET_LIMIT);
        const binding = {grantId, version: 1, digest: data.artifact_sha256};
        await verifyCheckpointSelection(await this.request("/v2/receipts/" + grantId, signal), grantId, inv, binding.digest);
        const bytes = await this.readBoundEvidence(scope, episode, binding, signal, true);
        requireConversation(bytes.length === data.size_bytes);
        const evidence = await parseCheckpointEvidence(bytes);
        signal.throwIfAborted();
        return {evidence, bytes, digest: binding.digest};
      }
    }
    const current = await this.info(signal);
    requireConversation(current.generation === episode.generation && current.head === episode.head,
      "Refresh the episode to read the current evidence grants.");
    return null;
  }
  async readCapturedMessage(view: CapturedPageView, id: string, signal: AbortSignal) {
    const item = view.page.selected.find(item => item.id === id);
    requireConversation(item && conversationId(view.session) && conversationId(view.investigation),
      "Select a message from the current capture page.");
    const current = await this.info(signal);
    requireConversation(current.generation === view.generation && current.sequence >= view.sequence
      && (current.sequence !== view.sequence || current.head === view.head), "Reopen this capture in its original lab.");
    const path = `/v2/sessions/${view.session}/investigations/${view.investigation}`;
    const bytes = await this.readBoundEvidence(path, current, item, signal, true);
    return selectedMessage(bytes, view, id);
  }
  async readOpenReview(episode: EpisodeSnapshot, recordId: string, reviewId: string, signal: AbortSignal) {
    requireConversation(conversationId(recordId) && conversationId(reviewId));
    const query = new URLSearchParams({generation: episode.generation, expected_head: episode.head});
    const path = `${episodePath(episode)}/records/${recordId}/reviews/${reviewId}?${query}`;
    const metadata = await this.recordRead(path, signal);
    const detail = episodeOpenReview(metadata, {generation: episode.generation, session: episode.session,
      investigation: episode.investigation.id, expectedHead: episode.head}, recordId, reviewId);
    const bytes = detail.source && await this.readBoundEvidence(episodePath(episode), episode, detail.source, signal, true);
    signal.throwIfAborted();
    return {detail, bytes};
  }
  private async readBoundEvidence(scopePath: string, snapshot: {generation: string; head: string}, binding: EpisodeEvidenceBinding,
    signal: AbortSignal, requireHead = false) {
    const query = new URLSearchParams({generation: snapshot.generation});
    if (requireHead) query.set("expected_head", snapshot.head);
    const path = `${scopePath}/evidence/${binding.grantId}/${binding.version}?${query}`;
    const bytes = await fetchEpisodeEvidence(this.transport, this.token, path, binding.digest, signal, this.requestDeadlineMs);
    // A grant or one of its dependencies can change while the body is in flight.
    const current = await this.info(signal);
    requireConversation(current.generation === snapshot.generation && current.head === snapshot.head,
      "The lab changed during the evidence read. Refresh the episode before opening this source.");
    signal.throwIfAborted();
    return bytes;
  }
  async listContexts(expected: ConversationInfo, session: ConversationSession, investigation: ConversationInvestigation,
    signal: AbortSignal, previous?: ContextPage): Promise<ContextPage> {
    requireConversation(conversationId(expected.generation) && investigation.session === session.id);
    const path = contextListPath(session.id, investigation.id);
    const query = new URLSearchParams({generation: expected.generation, limit: String(CONTEXT_PAGE_SIZE)});
    if (previous) {
      requireConversation(previous.generation === expected.generation && previous.session === session.id &&
        previous.investigation === investigation.id && conversationHash(previous.head) && conversationInteger(previous.next, 1));
      query.set("before_sequence", String(previous.next)); query.set("expected_head", previous.head);
    }
    const raw = conversationObject(await this.request(`${path}?${query}`, signal));
    requireConversation(raw.schema === "episode-contexts/1" && raw.read_only === true && raw.generation === expected.generation &&
      raw.session_id === session.id && raw.investigation_id === investigation.id && conversationHash(raw.head) &&
      (!previous || raw.head === previous.head) && Array.isArray(raw.items) && raw.items.length <= CONTEXT_PAGE_SIZE);
    let last = previous?.next ?? null;
    const items: ContextListItem[] = raw.items.map(value => {
      const row = conversationObject(value);
      requireConversation(conversationInteger(row.sequence, 1) && (last === null || row.sequence < last));
      last = row.sequence;
      if (row.accessible === false) {
        requireConversation(Object.keys(row).length === 2);
        return {accessible: false, sequence: row.sequence};
      }
      requireConversation(row.accessible === true && Object.keys(row).length === 6 && conversationId(row.context_id) &&
        (row.route === "anthropic_direct" || row.route === "openrouter_inferencenet") &&
        conversationInteger(row.request_bytes, 1) && row.request_bytes <= 4 * 1024 * 1024 &&
        conversationInteger(row.manifest_bytes, 1) && row.manifest_bytes <= 16 * 1024 * 1024);
      return {accessible: true, sequence: row.sequence, id: row.context_id, route: row.route,
        requestBytes: row.request_bytes, manifestBytes: row.manifest_bytes};
    });
    requireConversation(raw.next_before_sequence === null ||
      (items.length === CONTEXT_PAGE_SIZE && conversationInteger(raw.next_before_sequence, 1) && raw.next_before_sequence === last));
    signal.throwIfAborted();
    return {generation: raw.generation, session: session.id, investigation: investigation.id, head: raw.head, items,
      next: raw.next_before_sequence === null ? null : raw.next_before_sequence};
  }
  private contextOriginal(generation: string, session: string, investigation: string, id: string, signal: AbortSignal) {
    requireConversation(conversationId(id) && conversationId(generation));
    return this.request(`${contextListPath(session, investigation)}/${id}?generation=${generation}`, signal);
  }
  async readContext(expected: ConversationInfo, session: ConversationSession, investigation: ConversationInvestigation,
    id: string, signal: AbortSignal): Promise<RustContext> {
    requireConversation(conversationId(id) && investigation.session === session.id);
    const before = await this.info(signal); sameConversationGeneration(before, expected);
    const value = await parseRustContext(await this.contextOriginal(expected.generation, session.id, investigation.id, id, signal), id);
    requireConversation(value.session === session.id && value.investigation === investigation.id,
      "This saved context belongs to another session or investigation. No source bodies are displayed.");
    const after = await this.info(signal); sameConversationGeneration(after, expected);
    requireConversation(after.sequence >= before.sequence); signal.throwIfAborted(); return value;
  }
  private async verifyCommitted(raw: unknown, pending: PendingConversation, signal: AbortSignal): Promise<{receipt: ConversationReceipt; context?: RustContext; focus?: SessionFocusRead; followupContent?: "verified" | "unavailable"}> {
    const receipt = parseConversationReceipt(raw, pending), id = conversationCommandSession(pending.command);
    let verifiedContext: RustContext | undefined;
    let verifiedFocus: SessionFocusRead | undefined;
    let followupContent: "verified" | "unavailable" | undefined;
    const session = parseConversationSession(await this.request(`/v2/entities/${encodeURIComponent(`session:${id}`)}`, signal), id);
    requireConversation(session.version >= (receipt.outcome.session_version ?? Math.max(1, pending.sessionVersion)));
    if (pending.command.type === "message.set_topic") {
      const p = pending.command.payload;
      const message = parseConversationMessage(await this.request(`/v2/entities/${encodeURIComponent("message:"+p.message_id)}`,signal),id);
      requireConversation(message.id === p.message_id);
      const saved = await this.readMessageTopic(pending.generation,message,signal,receipt.command_id);
      requireConversation(saved.version === receipt.outcome.version && saved.label === p.label && saved.previous === receipt.outcome.previous_command_id &&
        saved.sourceHash === receipt.outcome.source_sha256 && saved.sourceBytes === receipt.outcome.source_bytes &&
        saved.origin?.request_hash === receipt.request_hash && saved.origin.sequence === receipt.sequence && saved.origin.head === receipt.head,
        "The stored topic version differs from its command receipt. The command remains unresolved.");
    }
    if (pending.command.type === "message.append") {
      const message = parseConversationMessage(await this.request(`/v2/entities/${encodeURIComponent(`message:${pending.command.payload.message_id}`)}`, signal), id);
      requireConversation(message.id === pending.command.payload.message_id && message.content === pending.command.payload.content &&
        message.insertionVersion === receipt.outcome.session_version &&
        (pending.command.payload.routing_focus_version === undefined ? !message.routing :
          message.routing?.version === pending.command.payload.routing_focus_version && message.routing.investigation === pending.routingInvestigation),
        "The retained message differs from the saved request. The command remains unresolved.");
    }
    if (pending.command.type === "session.set_focus") {
      verifiedFocus = await this.focus(id, signal);
      const origin = verifiedFocus.origin;
      requireConversation(origin && verifiedFocus.version >= receipt.outcome.version &&
        (verifiedFocus.version === receipt.outcome.version ?
          verifiedFocus.investigation === pending.command.payload.investigation_id && origin.command_id === receipt.command_id &&
          origin.request_hash === receipt.request_hash && origin.head === receipt.head && origin.sequence === receipt.sequence :
          origin.sequence > receipt.sequence && origin.command_id !== receipt.command_id),
        "The routing record and its receipt disagree. The saved command remains unresolved.");
    }
    if (pending.command.type === "investigation.create") {
      const value = await this.investigation(pending.command.payload.investigation_id, id, signal);
      requireConversation(value.question === pending.command.payload.question &&
        (value.version !== 1 || value.mode === "exploration"), "The retained investigation differs from the saved question. The command remains unresolved.");
    }
    if (pending.command.type === "episode.record_followup_question") {
      const p = pending.command.payload;
      // Generic entity reads deliberately hide episode records. Use the scoped current-grant read.
      let rawNote: unknown;
      try {
        rawNote = await this.request(`/v2/sessions/${encodeURIComponent(id)}/investigations/${encodeURIComponent(p.investigation_id)}/followups/${encodeURIComponent(p.followup_id)}`, signal);
      } catch (error) {
        // A matching receipt proves this exact command committed. Current source access is a separate fact.
        // Only the typed scoped access refusals qualify; transport and malformed responses remain unresolved.
        if (pending.episodeBinding?.sourceRecordId && error instanceof ConversationHttpError &&
            error.status === 409 && error.category === "conflict") followupContent = "unavailable";
        else throw error;
      }
      if (followupContent !== "unavailable") {
        const note = conversationObject(rawNote), data = conversationObject(note.data);
        requireConversation(note.key === receipt.outcome.entity_key && note.kind === "episode_followup" && note.version === 1 &&
          data.followup_id === p.followup_id && data.session_id === id && data.investigation_id === p.investigation_id &&
          data.question === p.question && data.author_command_id === pending.episodeBinding?.authorCommandId &&
          data.source_record_id === pending.episodeBinding?.sourceRecordId &&
          data.investigation_version === pending.command.preconditions[`investigation:${p.investigation_id}`],
          "The scoped follow-up differs from the saved command. The command remains unresolved.");
        followupContent = "verified";
      }
    }
    if (pending.command.type === "context.retain") {
      const policy = pending.command.payload;
      const investigation = await this.investigation(policy.investigation_id, id, signal);
      requireConversation(investigation.version >= pending.command.preconditions[`investigation:${policy.investigation_id}`]);
      const rawContext = await this.contextOriginal(pending.generation, id, investigation.id, policy.context_id, signal);
      const context = await parseRustContext(rawContext, policy.context_id);
      const retained = conversationObject(conversationObject(conversationObject(rawContext).context).data);
      requireConversation(conversationCanonical(retained.policy) === conversationCanonical(policy) && context.version === receipt.outcome.version &&
        context.session === id && context.investigation === policy.investigation_id && context.cutoff === pending.sessionVersion &&
        context.requestSha === receipt.outcome.request_sha256 && context.manifestSha === receipt.outcome.manifest_sha256 &&
        context.sources.length === policy.message_ids.length && context.scientificHead === null,
        "The retained context does not match the saved selections, cutoff or receipt. The command remains unresolved.");
      const messageBindings = conversationObject(retained.bindings).messages;
      requireConversation(Array.isArray(messageBindings) && messageBindings.length === policy.message_ids.length);
      for (const [index, messageId] of policy.message_ids.entries()) {
        const message = parseConversationMessage(await this.request(`/v2/entities/${encodeURIComponent(`message:${messageId}`)}`, signal), id);
        const source = context.sources[index], binding = conversationObject(messageBindings[index]);
        requireConversation(message.id === messageId && message.insertionVersion <= pending.sessionVersion &&
          binding.message_id === messageId && binding.version === message.version && binding.insertion_session_version === message.insertionVersion &&
          source.id === `message:${messageId}` && source.selected && source.content === message.content,
          "The prepared originals differ from the retained messages. The command remains unresolved.");
      }
      verifiedContext = context;
    }
    const after = await this.info(signal); sameConversationGeneration(after, {generation: pending.generation, schema_version: pending.storeSchema});
    requireConversation(after.sequence >= receipt.sequence && (after.sequence !== receipt.sequence || after.head === receipt.head));
    requireConversation(!verifiedFocus?.origin || verifiedFocus.origin.sequence <= after.sequence &&
      (verifiedFocus.origin.sequence !== after.sequence || verifiedFocus.origin.head === after.head));
    signal.throwIfAborted(); return {receipt, ...(verifiedContext ? {context: verifiedContext} : {}), ...(verifiedFocus ? {focus:verifiedFocus} : {}), ...(followupContent ? {followupContent} : {})};
  }
  async submit(journal: ConversationJournal, expected: ConversationInfo, session: ConversationSession | string,
    content: string | undefined, signal: AbortSignal, lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return this.submitFresh(journal, expected, before => prepareConversationCommand(before, session, content), signal, lock);
  }
  async setFocus(journal: ConversationJournal, expected: ConversationInfo, session: ConversationSession,
    target: ConversationInvestigation | null, signal: AbortSignal, lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return this.submitFresh(journal, expected, before => prepareFocusCommand(before, session, target), signal, lock);
  }
  async setMessageTopic(journal: ConversationJournal, expected: ConversationInfo, session: ConversationSession,
    topic: MessageTopic, label: string | null, signal: AbortSignal, lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return this.submitFresh(journal,expected,async before => {
      requireConversation(session.messageTopics && topic.message.session === session.id &&
        (label === null ? topic.status === "active" : label !== topic.label));
      const current = await this.readMessageTopic(before.generation,topic.message,signal);
      requireConversation(current.version === topic.version && current.origin?.head === topic.origin?.head &&
        current.sourceHash === topic.sourceHash, "The topic changed. Refresh the palette before editing it.");
      return prepareTopicCommand(before,session,topic.message,topic.version,label);
    },signal,lock);
  }
  async createInvestigation(journal: ConversationJournal, expected: ConversationInfo, session: ConversationSession, id: string, question: string,
    signal: AbortSignal, lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return this.submitFresh(journal, expected, async before => {
      const current = parseConversationSession(await this.request(`/v2/entities/${encodeURIComponent(`session:${session.id}`)}`, signal), session.id);
      requireConversation(current.version === session.version, "The session changed. Refresh its messages before creating an investigation.");
      return prepareInvestigationCommand(before, session, id, question);
    }, signal, lock);
  }
  async recordEpisodeFollowup(journal: ConversationJournal, expected: ConversationInfo, episode: EpisodeSnapshot, question: string,
    signal: AbortSignal, lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return this.submitFresh(journal, expected, before => prepareEpisodeFollowup(before, episode, question), signal, lock);
  }
  async retainContext(journal: ConversationJournal, expected: ConversationInfo, session: ConversationSession, investigation: ConversationInvestigation,
    messages: ConversationMessage[], id: string, route: PreparationRoute, maxSourceBytes: number, maxOutputTokens: number,
    signal: AbortSignal, lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return this.submitFresh(journal, expected, async before => {
      // Validate the chosen originals before any staging or POST, then compare their immutable server records.
      const pending = await prepareContextCommand(before, session, investigation, messages, id, route, maxSourceBytes, maxOutputTokens);
      const current = parseConversationSession(await this.request(`/v2/entities/${encodeURIComponent(`session:${session.id}`)}`, signal), session.id);
      const actual = await this.investigation(investigation.id, session.id, signal);
      requireConversation(current.version === session.version && actual.version === investigation.version && actual.question === investigation.question,
        "The session or investigation changed. Refresh and reselect the messages before preparing context.");
      for (const selected of messages) {
        const message = parseConversationMessage(await this.request(`/v2/entities/${encodeURIComponent(`message:${selected.id}`)}`, signal), session.id);
        requireConversation(conversationCanonical(message) === conversationCanonical(selected), "A selected message changed. Refresh before preparing context.");
      }
      return pending;
    }, signal, lock);
  }
  private async submitFresh(journal: ConversationJournal, expected: ConversationInfo,
    prepare: (info: ConversationInfo) => Promise<PendingConversation>, signal: AbortSignal, lock: ConversationLock): Promise<ConversationResolution> {
    return lock(async () => {
      requireConversation(await journal.read() === null, "Resolve or acknowledge the saved command before creating another record.");
      const before = await this.info(signal); sameConversationGeneration(before, expected);
      // Retain a strict head: the wire envelope has no generation precondition.
      const pending = await prepare(before);
      signal.throwIfAborted(); await journal.stage(pending); await journal.assertCurrent(pending);
      let postReturned = false;
      try {
        // This is the only POST call site. A reloaded pending command never reaches it.
        const raw = await this.request(pending.command.type === "context.retain" ? "/v2/context/commands" : "/v2/commands", signal, pending.requestJson);
        postReturned = true;
        const verified = await this.verifyCommitted(raw, pending, signal);
        await journal.finish(pending, verified.receipt);
        return {kind: "committed", ...verified, pending};
      } catch (error) {
        // These typed application responses are pre-commit rejections in labd.
        // Storage/transport/format failures and authentication failures stay uncertain.
        if (!postReturned && error instanceof ConversationHttpError &&
          (error.status === 400 && error.category === "invalid" || error.status === 404 && error.category === "not_found" || error.status === 409 && error.category === "conflict")) {
          try {
            const after = await this.info(signal); sameConversationGeneration(after, expected);
            const rejected = await journal.reject(pending, {status: error.status as 400 | 404 | 409, category: error.category as "invalid" | "not_found" | "conflict"});
            return {kind: "rejected", pending: rejected};
          } catch { /* Retain the original unresolved command if identity or storage cannot be checked. */ }
        }
        return {kind: "unresolved", pending, message: conversationError(error)};
      }
    });
  }
  async resolve(journal: ConversationJournal, expected: ConversationInfo, signal: AbortSignal,
    lock: ConversationLock = browserConversationLock): Promise<ConversationResolution> {
    return lock(async () => {
      const pending = await journal.read(); requireConversation(pending, "There is no saved command to resolve.");
      sameConversationGeneration(expected, {generation: pending.generation, schema_version: pending.storeSchema});
      const before = await this.info(signal); sameConversationGeneration(before, expected);
      if (pending.rejection) return {kind: "rejected", pending};
      let receiptReturned = false;
      try {
        const raw = await this.request(`/v2/receipts/${encodeURIComponent(pending.command.command_id)}`, signal);
        receiptReturned = true;
        const verified = await this.verifyCommitted(raw, pending, signal);
        await journal.finish(pending, verified.receipt);
        return {kind: "committed", ...verified, pending};
      } catch (error) {
        if (!receiptReturned && error instanceof ConversationHttpError && error.status === 404) {
          const after = await this.info(signal); sameConversationGeneration(after, expected);
          return {kind: "unresolved", pending, notFound: true,
            message: "No receipt was found. This does not establish that the command failed. Its identity is preserved; it will not be sent again."};
        }
        return {kind: "unresolved", pending, message: receiptReturned && error instanceof ConversationHttpError && error.status === 404 ?
          "The receipt was found, but its retained record could not be verified. The command remains unresolved." : conversationError(error)};
      }
    });
  }
  async acknowledgeRejection(journal: ConversationJournal, expected: ConversationInfo, signal: AbortSignal,
    lock: ConversationLock = browserConversationLock): Promise<void> {
    return lock(async () => {
      const pending = await journal.read(); requireConversation(pending?.rejection, "Only a confirmed rejection can be acknowledged.");
      sameConversationGeneration(expected, {generation: pending.generation, schema_version: pending.storeSchema});
      const info = await this.info(signal); sameConversationGeneration(info, expected);
      await journal.finish(pending, "acknowledged-rejection");
    });
  }
}
