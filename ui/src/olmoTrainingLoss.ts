// The writer emits its loss sum and token-normalized mean as float32 values before each update.
// Older or incomplete reports still carry usable checkpoint references.
import {conversationInteger} from "./rustConversation.ts";

type Fields = Record<string,unknown>;
function fields(value: unknown): value is Fields {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function loss(value: unknown): value is number {
  return typeof value === "number" && value >= 0 && value <= 3.4028234663852886e38;
}
export interface TrainingLoss {
  writerHash: string;
  episodeIds: string[];
  targetTokens: number;
  means: number[];
}

export function trainingLoss(writer: Fields, writerHash: string): TrainingLoss | null {
  const lifecycle = writer.lifecycle;
  if (!fields(lifecycle) || lifecycle.initial_trainer_step !== 0 || lifecycle.final_trainer_step !== 3 ||
      lifecycle.updates_completed_here !== 3 || !fields(lifecycle.config) || lifecycle.config.global_updates !== 3) return null;
  const episodeIds = lifecycle.config.episode_ids;
  if (!Array.isArray(episodeIds) || episodeIds.length !== 2 || episodeIds[0] === episodeIds[1] ||
      !episodeIds.every(id => typeof id === "string" && id.length > 0)) return null;
  const receipts = lifecycle.update_receipts;
  if (!Array.isArray(receipts) || receipts.length !== 3) return null;

  let targetTokens = 0;
  const means: number[] = [];
  for (const [index, row] of receipts.entries()) {
    if (!fields(row) || row.optimizer_steps !== index + 1 || row.world_size !== 1 || row.global_episodes !== 2 ||
        !Array.isArray(row.global_episode_ids) || row.global_episode_ids.length !== 2 ||
        !row.global_episode_ids.every((id, i) => id === episodeIds[i])) return null;
    const tokens = row.global_supervised_tokens;
    if (!conversationInteger(tokens, 1) || tokens > 2 ** 24 || (index > 0 && tokens !== targetTokens)) return null;
    if (!loss(row.global_loss_sum) || !loss(row.global_loss_mean) ||
        Math.fround(row.global_loss_sum / tokens) !== row.global_loss_mean) return null;
    targetTokens = tokens;
    means.push(row.global_loss_mean);
  }
  return {writerHash, episodeIds, targetTokens, means};
}
