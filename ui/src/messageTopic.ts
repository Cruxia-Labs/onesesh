import {conversationBytes, conversationHash, conversationId, conversationInteger, conversationObject, conversationSha,
  requireConversation, validTopicLabel, type ConversationMessage} from "./rustConversation.ts";

interface TopicOrigin {command_id: string; request_hash: string; sequence: number; head: string}
export interface MessageTopic {
  message: ConversationMessage; version: number; status: "not_supplied" | "active" | "dismissed"; label: string | null;
  origin: TopicOrigin | null; previous: string | null; sourceOrigin: TopicOrigin; sourceHash: string; sourceBytes: number;
}
/** Colour groups visually equivalent labels across messages. The retained label stays verbatim. */
export function topicSwatch(label: string): number {
  let hash = 2166136261;
  for (const byte of new TextEncoder().encode(label.normalize("NFC"))) {
    hash = Math.imul(hash ^ byte,16777619);
  }
  return (hash >>> 0) % 4;
}
function origin(value: unknown): TopicOrigin {
  const o = conversationObject(value);
  requireConversation(conversationId(o.command_id) && conversationHash(o.request_hash) && conversationInteger(o.sequence,1) && conversationHash(o.head));
  return {command_id:o.command_id,request_hash:o.request_hash,sequence:o.sequence,head:o.head};
}
export async function parseMessageTopic(value: unknown, generation: string, message: ConversationMessage, commandId?: string): Promise<MessageTopic> {
  const o = conversationObject(value), source = conversationObject(o.source), sourceOrigin = origin(source.origin);
  requireConversation(o.schema === "message-topic/1" && o.generation === generation && o.session_id === message.session && o.message_id === message.id &&
    o.director_availability === "unavailable" && source.entity_version === message.version && source.insertion_session_version === message.insertionVersion &&
    source.text_bytes === conversationBytes(message.content) && source.text_sha256 === await conversationSha(message.content) && conversationInteger(o.version));
  const record = o.origin === null ? null : origin(o.origin);
  if (o.version === 0) {
    requireConversation(o.status === "not_supplied" && o.author === null && o.label === null && record === null && o.previous_command_id === null && commandId === undefined);
  } else {
    requireConversation(o.author === "owner" && record && record.sequence > sourceOrigin.sequence && record.head !== sourceOrigin.head &&
      record.command_id !== sourceOrigin.command_id && (commandId === undefined || record.command_id === commandId) &&
      (o.version === 1 ? o.previous_command_id === null : conversationId(o.previous_command_id) &&
        o.previous_command_id !== record.command_id && o.previous_command_id !== sourceOrigin.command_id) &&
      (o.status === "active" && validTopicLabel(o.label) || o.version > 1 && o.status === "dismissed" && o.label === null));
  }
  return {message,version:o.version,status:o.status as MessageTopic["status"],label:o.label as string | null,
    origin:record,previous:o.previous_command_id as string | null,sourceOrigin,sourceHash:source.text_sha256 as string,sourceBytes:source.text_bytes as number};
}
export function checkEarlierTopic(current: MessageTopic, earlier: MessageTopic): void {
  requireConversation(current.origin && earlier.origin && current.previous === earlier.origin.command_id && earlier.version + 1 === current.version &&
    earlier.origin.sequence < current.origin.sequence && earlier.message.id === current.message.id && earlier.message.session === current.message.session &&
    earlier.sourceHash === current.sourceHash && earlier.sourceOrigin.head === current.sourceOrigin.head);
}
