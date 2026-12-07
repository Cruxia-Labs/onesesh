import {conversationCanonical, conversationHash, conversationId, conversationInteger,
  conversationObject, conversationSha, requireConversation} from "./rustConversation.ts";
import type {EpisodeEvidenceBinding} from "./episodeRecords.ts";

export const omissionLabels = {
  not_selected: "Not selected", outside_grant: "Outside the source grant",
  unavailable: "Source unavailable", redacted: "Redacted", uncovered_range: "Range outside capture"
} as const;

type Reason = keyof typeof omissionLabels;
type Phase = "backfill" | "live";
type Stream = {id: string; version: number; cursor: string; lastCommand: string; phase: Phase};
type CapturedItem = EpisodeEvidenceBinding & {id: string};
export type CapturePage = {cursor: string; previous: string | null; version: number; phase: Phase;
  selected: CapturedItem[]; omitted: {id: string; reason: Reason}[]};
export type CapturedPageView = {kind: "available"; generation: string; session: string; investigation: string; stream: Stream;
  page: CapturePage; head: string; sequence: number};
export type CaptureCoverage = CapturedPageView | {kind: "missing" | "unavailable"};

export function selectedMessage(bytes: Uint8Array, coverage: CapturedPageView, itemId: string) {
  const doc = conversationObject(JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(bytes)));
  requireConversation(doc.schema === "catechism-selected-codex-item/1" && doc.generation === coverage.generation
    && doc.session_id === coverage.session && doc.investigation_id === coverage.investigation && doc.item_id === itemId
    && (doc.role === "user" || doc.role === "assistant") && typeof doc.text === "string" && doc.text.length > 0
    && new TextEncoder().encode(doc.text).length <= 65536, "The source does not verify as this selected Codex message.");
  return {id: itemId, role: doc.role, text: doc.text};
}

export async function captureStreamId(session: string, investigation: string): Promise<string> {
  requireConversation(conversationId(session) && conversationId(investigation));
  return "cx-capture-stream-" + await conversationSha(conversationCanonical(["catechism-codex/1", "capture-stream", session, investigation]));
}

export function capturePageId(stream: string, cursor: string): Promise<string> {
  requireConversation(conversationId(stream) && conversationId(cursor));
  return conversationSha(conversationCanonical([stream, cursor]));
}

function entity(raw: unknown, kind: string, id: string, stream: string, session: string, investigation: string) {
  const row = conversationObject(raw), data = conversationObject(row.data);
  requireConversation(row.key === kind + ":" + id && row.kind === kind && conversationInteger(row.version, 1)
    && data.session_id === session && data.investigation_id === investigation && data.stream_id === stream);
  return {data, version: row.version};
}

export function captureStream(raw: unknown, id: string, session: string, investigation: string): Stream {
  const {data, version} = entity(raw, "codex_capture_stream", id, id, session, investigation);
  requireConversation(conversationId(data.cursor) && conversationId(data.last_page_command_id)
    && (data.phase === "backfill" || version > 1 && data.phase === "live"));
  return {id, version, cursor: data.cursor, lastCommand: data.last_page_command_id, phase: data.phase};
}

export function capturePage(raw: unknown, id: string, stream: Stream, session: string, investigation: string,
  cursor: string, expectedVersion: number): CapturePage {
  const {data, version} = entity(raw, "codex_capture_page", id, stream.id, session, investigation);
  requireConversation(version === 1 && conversationInteger(expectedVersion, 1) && data.stream_version === expectedVersion
    && expectedVersion <= stream.version && data.cursor === cursor && conversationId(data.page_command_id)
    && (expectedVersion !== stream.version || data.page_command_id === stream.lastCommand && cursor === stream.cursor && data.phase === stream.phase)
    && (data.previous_cursor === null || conversationId(data.previous_cursor) && data.previous_cursor !== cursor)
    && (data.previous_cursor === null) === (expectedVersion === 1) && (data.phase === "backfill" || expectedVersion > 1 && data.phase === "live" && stream.phase === "live")
    && Array.isArray(data.items) && Array.isArray(data.omissions) && data.items.length + data.omissions.length <= 64);
  const selected = data.items.map(value => {
    const item = conversationObject(value);
    requireConversation(conversationId(item.item_id) && conversationId(item.grant_id) && conversationInteger(item.grant_version, 1)
      && conversationHash(item.artifact_sha256));
    return {id: item.item_id, grantId: item.grant_id, version: item.grant_version, digest: item.artifact_sha256};
  });
  const omitted = data.omissions.map(value => {
    const item = conversationObject(value);
    requireConversation(conversationId(item.item_id) && typeof item.reason === "string" && Object.hasOwn(omissionLabels, item.reason));
    return {id: item.item_id, reason: item.reason as Reason};
  });
  requireConversation(new Set([...selected, ...omitted].map(item => item.id)).size === selected.length + omitted.length);
  return {cursor, previous: data.previous_cursor, version: expectedVersion, phase: data.phase, selected, omitted};
}
