import {conversationHash, conversationId, conversationInteger, conversationObject, extendConversationMessages, parseConversationPageItems,
  requireConversation, type ConversationMessage} from "./rustConversation.ts";

export type MessageView = {kind: "investigation"; investigation: string} | {kind: "general" | "legacy"};
export type HistoryDirection = "oldest" | "latest";
export type MessageHistory = ({direction: "oldest"; nextCursor: number} | {direction: "latest"; previousCursor: number}) & {
  hasMore: boolean;
  items: ConversationMessage[];
  session: string;
  generation: string;
  view: MessageView;
  snapshot: string;
};

export function historyCursor(history: MessageHistory): number {
  return history.direction === "latest" ? history.previousCursor : history.nextCursor;
}

export function viewInvestigation(view: MessageView): string | null {
  return view.kind === "investigation" ? view.investigation : null;
}

export function historyTitle(view: MessageView): string {
  if (view.kind === "investigation") return `Messages for ${view.investigation}`;
  return view.kind === "general" ? "General conversation messages" : "Messages without recorded routing";
}

export function historyPath(session: string, view: MessageView, limit: number, previous?: MessageHistory, direction: HistoryDirection = previous?.direction ?? "oldest"): string {
  requireConversation(conversationId(session) && (view.kind !== "investigation" || conversationId(view.investigation)));
  const query = new URLSearchParams({view: view.kind});
  if (view.kind === "investigation") query.set("investigation_id", view.investigation);
  query.set("limit", String(limit));
  if (previous) {
    requireConversation(previous.hasMore && previous.direction === direction && previous.session === session && previous.view.kind === view.kind &&
      viewInvestigation(previous.view) === viewInvestigation(view) && conversationHash(previous.snapshot));
    query.set(direction === "latest" ? "before" : "after", String(historyCursor(previous)));
    query.set("snapshot", previous.snapshot);
  }
  const endpoint = direction === "latest" ? "recent-message-history" : "message-history";
  return `/v2/sessions/${session}/${endpoint}?${query}`;
}

export function readHistoryPage(value: unknown, generation: string, session: string, view: MessageView, limit: number, previous?: MessageHistory, direction: HistoryDirection = previous?.direction ?? "oldest"): MessageHistory {
  const obj = conversationObject(value);
  const latest = direction === "latest";
  requireConversation(obj.schema === (latest ? "session-recent-message-history/1" : "session-message-history/1") && obj.generation === generation && obj.session_id === session && obj.view === view.kind &&
    obj.investigation_id === viewInvestigation(view) && conversationHash(obj.snapshot) &&
    (!previous || obj.snapshot === previous.snapshot && previous.hasMore && previous.direction === direction && previous.generation === generation && previous.session === session && previous.view.kind === view.kind &&
      viewInvestigation(previous.view) === viewInvestigation(view)),
    "The message page belongs to a different session, view or snapshot.");
  const items = parseConversationPageItems(obj.items, obj.has_more, session, limit);
  const cursor = latest ? obj.previous_cursor : obj.next_cursor;
  const boundary = previous ? historyCursor(previous) : 0;
  requireConversation(typeof obj.has_more === "boolean" && conversationInteger(cursor) &&
    (items.length === 0 ? cursor === boundary && !obj.has_more :
      cursor > 0 && (!previous || (latest ? cursor < boundary : cursor > boundary))),
    "The message page did not advance in the selected direction.");
  requireConversation(items.every(message => view.kind === "legacy" ? message.routing === undefined :
    message.routing !== undefined && message.routing.investigation === viewInvestigation(view)),
    "The messages do not match the selected routing history.");
  const retained = previous?.items ?? [];
  const joined = latest ? extendConversationMessages(items, retained) : extendConversationMessages(retained, items);
  return {items: joined, hasMore: obj.has_more, snapshot:obj.snapshot, generation, session, view,
    ...(latest ? {direction: "latest", previousCursor: cursor} : {direction: "oldest", nextCursor: cursor})};
}

/** Selection spans visible pages and views, in the session's original insertion order. */
export function selectContextMessage(selected: ConversationMessage[], message: ConversationMessage, include: boolean): ConversationMessage[] {
  if (!include) return selected.filter(row => row.id !== message.id);
  if (selected.length >= 16 || selected.some(row => row.id === message.id)) return selected;
  requireConversation(selected.every(row => row.session === message.session));
  return [...selected, message].sort((left, right) => left.insertionVersion - right.insertionVersion);
}
