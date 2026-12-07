import {episodeForecast, type Forecast} from "./episodeForecast.ts";
import {episodeProgress, type ProgressState, type SelectedExecution} from "./episodeProgress.ts";
import {conversationBytes, conversationHash, conversationId, conversationInteger, conversationObject,
  conversationSha, parseConversationInvestigation, requireConversation, validConversationContent,
  type ConversationInvestigation} from "./rustConversation.ts";

export interface EpisodeActionRecord {
  authorCommandId: string; instruction: string; investigationVersion: number;
  sourceRecordId: string | null; completedFollowupId: string | null;
}
export type EpisodeAction = {status: "not_recorded" | "source_unavailable"} |
  {status: "pending" | "completed" | "requires_reauthoring"; record: EpisodeActionRecord};
export interface EpisodeSource {id: string; kind: string; digest: string; statement: string; documentJson: string; openReviewIds: string[]}
export interface EpisodeSnapshot {
  selectedExecution?: SelectedExecution;
  generation: string; head: string; session: string; sessionVersion: number; investigation: ConversationInvestigation;
  actionVersion: number; action: EpisodeAction; source: EpisodeSource | null; forecast: Forecast; progress: ProgressState;
}
const nullableId = (value: unknown): value is string | null => value === null || conversationId(value);
const exact = (value: Record<string, unknown>, keys: string) => requireConversation(Object.keys(value).sort().join(",") === keys);

/** Only the scoped read can disclose action and evidence after current grant checks. */
export async function episodeWorkbench(value: unknown, generation: string, session: string, investigation: string): Promise<EpisodeSnapshot> {
  const envelope = conversationObject(value), episode = conversationObject(envelope.episode);
  const forecast = episodeForecast(value, generation, session, investigation);
  const current = parseConversationInvestigation(episode.investigation, investigation, session);
  requireConversation(conversationInteger(episode.session_version, 1) && conversationInteger(episode.action_version));
  const authored = conversationObject(episode.authored_next_action);
  let action: EpisodeAction;
  if (authored.status === "not_recorded" || authored.status === "source_unavailable") {
    exact(authored, "status");
    requireConversation(authored.status !== "not_recorded" || episode.action_version === 0);
    requireConversation(authored.status !== "source_unavailable" || episode.action_version > 0);
    action = {status: authored.status};
  } else {
    requireConversation(["pending", "completed", "requires_reauthoring"].includes(String(authored.status)) && episode.action_version > 0);
    const record = conversationObject(authored.record);
    requireConversation(record.session_id === session && record.investigation_id === investigation &&
      conversationInteger(record.investigation_version, 1) && record.investigation_version <= current.version &&
      conversationId(record.author_command_id) && record.kind === "record_followup_question" &&
      validConversationContent(record.instruction) && nullableId(record.source_record_id) && nullableId(record.completed_followup_id));
    requireConversation(authored.status === "completed" ? record.completed_followup_id !== null :
      record.completed_followup_id === null && (authored.status === "pending" ? record.investigation_version === current.version : record.investigation_version !== current.version));
    action = {status: authored.status as "pending" | "completed" | "requires_reauthoring", record: {
      authorCommandId: record.author_command_id, instruction: record.instruction, investigationVersion: record.investigation_version,
      sourceRecordId: record.source_record_id, completedFollowupId: record.completed_followup_id}};
  }
  let source: EpisodeSource | null = null;
  const sourceId = "record" in action ? action.record.sourceRecordId : null;
  if (sourceId === null) requireConversation(envelope.source_record === null);
  else {
    const view = conversationObject(envelope.source_record), entity = conversationObject(view.record), data = conversationObject(entity.data);
    const document = conversationObject(data.document), review = conversationObject(view.review_state), reviewData = conversationObject(review.data);
    requireConversation(entity.key === `scientific_record:${sourceId}` && entity.kind === "scientific_record" && entity.version === 1 &&
      data.record_id === sourceId && data.investigation_id === investigation && conversationHash(document.sha256) &&
      conversationInteger(document.size_bytes, 1) && typeof view.document_json === "string" &&
      conversationBytes(view.document_json) === document.size_bytes && await conversationSha(view.document_json) === document.sha256 &&
      review.key === `scientific_review_state:${sourceId}` && review.kind === "scientific_review_state" && conversationInteger(review.version, 1) &&
      reviewData.record_id === sourceId && Array.isArray(reviewData.open_review_ids) && reviewData.open_review_ids.every(conversationId));
    const parsed = conversationObject(JSON.parse(view.document_json));
    exact(parsed, "dependencies,kind,revises,schema_version,sources,statement");
    requireConversation(parsed.schema_version === 1 && ["observation", "hypothesis", "interpretation", "contradiction", "decision"].includes(String(parsed.kind)) &&
      parsed.kind === data.kind && validConversationContent(parsed.statement) &&
      new Set(reviewData.open_review_ids).size === reviewData.open_review_ids.length);
    source = {id: sourceId, kind: String(parsed.kind), digest: document.sha256, statement: parsed.statement,
      documentJson: view.document_json, openReviewIds: [...reviewData.open_review_ids] as string[]};
  }
  return {generation, head: forecast.head, session, sessionVersion: episode.session_version, investigation: current,
    actionVersion: episode.action_version, action, source, forecast: forecast.forecast,
    progress: episodeProgress(envelope.progress, {generation, head: forecast.head, session, investigation})};
}
