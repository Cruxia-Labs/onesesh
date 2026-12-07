import { parseSpecification, reservationNanos, validateHumanPlan } from "./commands.ts";
import type { JsonObject } from "./types.ts";

export interface HumanPlanDraft {
  objective: string;
  specificationIds: string;
  resources: string[];
  reservationUsd: string;
  providerTurns: string;
}
export const emptyHumanPlan = (): HumanPlanDraft => ({objective: "", specificationIds: "", resources: [], reservationUsd: "", providerTurns: ""});

export function planFromDraft(draft: HumanPlanDraft): JsonObject {
  const plan: JsonObject = {objective: draft.objective,
    allowed_spec_ids: draft.specificationIds.split(/\r?\n/).map((id) => id.trim()).filter(Boolean),
    resources: [...draft.resources], max_reservation_nano_usd: reservationNanos(draft.reservationUsd)};
  if (draft.providerTurns.trim()) {
    plan.schema_version = 2;
    plan.provider_turns = parseSpecification(draft.providerTurns);
  }
  validateHumanPlan(plan);
  return plan;
}
