import {conversationHash, conversationId, conversationInteger, conversationObject,
  parseConversationInvestigation, requireConversation} from "./rustConversation.ts";

export type Forecast = {status: "not_supplied" | "not_recorded" | "source_unavailable"} | {
  status: "recorded"; origin: "fixture" | "live_provider"; model: string; route: string;
  investigator: string; prediction: string; plan: string;
  direction: "lower" | "higher" | "unchanged" | "inconclusive";
  draw: null | {seed: number; size: number; digest: string};
};
export type ForecastSnapshot = {head: string; forecast: Forecast};

/** Read the explicitly scoped return snapshot. Ignore unrelated episode fields. */
export function episodeForecast(value: unknown, generation: string, session: string, investigation: string): ForecastSnapshot {
  const envelope = conversationObject(value), episode = conversationObject(envelope.episode);
  requireConversation(envelope.schema === "episode-return/1" && envelope.read_only === true &&
    envelope.generation === generation && conversationHash(envelope.head) && episode.session_id === session);
  parseConversationInvestigation(episode.investigation, investigation, session);
  const head = envelope.head;
  if (episode.forecast === undefined) return {head, forecast: {status: "not_supplied"}};
  const f = conversationObject(episode.forecast);
  if (f.status === "not_recorded" || f.status === "source_unavailable") {
    requireConversation(Object.keys(f).length === 1);
    return {head, forecast: {status: f.status}};
  }
  requireConversation(f.status === "recorded" && (f.origin === "fixture" || f.origin === "live_provider") &&
    typeof f.model === "string" && f.model.length > 0 && f.model.length <= 200 &&
    typeof f.route === "string" && f.route.length > 0 && f.route.length <= 120 &&
    conversationId(f.investigator_id) && conversationId(f.prediction_command_id) && conversationHash(f.plan_sha256) &&
    f.metric === "post_edit_mse" && (f.direction === "lower" || f.direction === "higher" ||
      f.direction === "unchanged" || f.direction === "inconclusive"));
  let draw = null;
  if (f.draw !== null) {
    const d = conversationObject(f.draw);
    requireConversation(d.purpose === (f.origin === "fixture" ? "fixture" : "episode") && d.world_count === 256 &&
      conversationInteger(d.seed) && d.seed <= 0xffffffff && conversationHash(d.descriptor_sha256));
    draw = {seed: d.seed, size: d.world_count, digest: d.descriptor_sha256};
  }
  return {head, forecast: {status: "recorded", origin: f.origin, model: f.model, route: f.route,
    investigator: f.investigator_id, direction: f.direction, prediction: f.prediction_command_id, plan: f.plan_sha256, draw}};
}
