import {
  conversationBytes, conversationHash, conversationId, conversationInteger, conversationObject,
  conversationSha, requireConversation, validTopicLabel, type ConversationMessage,
} from "./rustConversation.ts";

export interface DirectorProposal {
  label: string; investigator: string; investigation: string; context: string; batch: string; call: string;
  result: string; execution: string; attempt: string; collection: string; model: string; route: string;
  visibleHash: string; visibleBytes: number; sourceHash: string; manifest: string; issuerQualified: boolean;
}

export async function parseDirectorProposal(
  raw: unknown, generation: string, message: ConversationMessage, investigation?: string,
): Promise<DirectorProposal> {
  const view = conversationObject(raw);
  const observation = conversationObject(view.observation);
  const source = conversationObject(observation.source);
  requireConversation(view.schema === "director-proposal/1" && view.generation === generation &&
    view.session_id === message.session && observation.human_session_id === message.session &&
    conversationId(view.investigation_id) && view.investigation_id === observation.investigation_id &&
    (investigation === undefined || view.investigation_id === investigation));
  requireConversation(source.message_id === message.id && source.version === message.version &&
    source.insertion_session_version === message.insertionVersion && source.source_bytes === conversationBytes(message.content) &&
    source.sha256 === await conversationSha(message.content));
  requireConversation(conversationId(view.collection_id) && view.batch_id === "batch-" + await conversationSha(view.collection_id) &&
    view.call_index === 0 && view.result_id === "result-" + await conversationSha(view.batch_id + ":0") &&
    typeof view.call_id === "string" && conversationBytes(view.call_id) >= 1 && conversationBytes(view.call_id) <= 200);
  requireConversation(conversationId(view.investigator_id) && conversationId(view.execution_id) &&
    conversationId(observation.context_id) && conversationId(observation.attempt_id) &&
    typeof view.issuer_live_qualified === "boolean" && validTopicLabel(observation.label) &&
    conversationHash(observation.manifest_sha256) && conversationHash(observation.visible_text_sha256) &&
    conversationInteger(observation.visible_text_bytes, 1));
  requireConversation((observation.route === "anthropic_direct" && observation.model === "claude-fable-5-1") ||
    (observation.route === "openrouter_inferencenet" && observation.model === "moonshotai/kimi-k3"));
  return {
    label: observation.label, investigator: view.investigator_id, investigation: view.investigation_id,
    context: observation.context_id, batch: view.batch_id, call: view.call_id, result: view.result_id,
    execution: view.execution_id, attempt: observation.attempt_id, collection: view.collection_id,
    route: observation.route, model: observation.model, visibleHash: observation.visible_text_sha256,
    visibleBytes: observation.visible_text_bytes, sourceHash: source.sha256, manifest: observation.manifest_sha256,
    issuerQualified: view.issuer_live_qualified,
  };
}
