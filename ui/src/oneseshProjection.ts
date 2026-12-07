import { parseHumanSnapshot } from "./onesesh.ts";
import type { HumanSnapshot, InvestigationView, ResultArrivalView } from "./onesesh.ts";

export interface ConversationProjection {
  session: HumanSnapshot;
  investigations: InvestigationView[];
  results: ResultArrivalView[] | null;
}

const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** Owner snapshot only. Never derive context or replies from private continuations. */
export function conversationProjection(value: unknown): ConversationProjection | null {
  if (!object(value)) throw new Error("Missing lab snapshot");
  if (value.human_session === undefined || value.human_session === null) return null;
  const parsed = parseHumanSnapshot(value.human_session);
  // Explicit DTO construction prevents unrelated service fields from becoming
  // conversation props, even if a future service adds them to its response.
  const session: HumanSnapshot = {
    schema_version: 1, read_only: true, session_id: parsed.session_id,
    head: parsed.head, version: parsed.version, focus_branch_id: parsed.focus_branch_id,
    messages: parsed.messages.map(({ message_id, text, branch_id, ordinal }) =>
      ({ message_id, text, branch_id, ordinal })),
    attention_events: parsed.attention_events.map(({ ordinal, from_branch_id, to_branch_id, after_message_id }) =>
      ({ ordinal, from_branch_id, to_branch_id, after_message_id })),
  };
  if (session.head !== value.head ||
      value.configured_human_session_id !== session.session_id) {
    throw new Error("Conversation and lab snapshot do not identify the same session and revision. Refresh the snapshot.");
  }
  if (!Array.isArray(value.branches) || !Array.isArray(value.investigation_modes)) {
    throw new Error("Conversation snapshot is missing investigation records");
  }
  const investigations: InvestigationView[] = [];
  const branches = new Map<string, InvestigationView>();
  for (const branch of value.branches) {
    if (!object(branch) || typeof branch.id !== "string" || !branch.id || branches.has(branch.id)) {
      throw new Error("Invalid investigation identity");
    }
    const item: InvestigationView = {
      branch_id: branch.id,
      label: typeof branch.title === "string" && branch.title ? branch.title : branch.id,
    };
    branches.set(branch.id, item);
    investigations.push(item);
  }
  const modes = new Set<string>();
  const names = { Exploration: "exploration", Planning: "planning", Execution: "execution" } as const;
  for (const state of value.investigation_modes) {
    if (!object(state) || state.schema_version !== 1 || typeof state.branch_id !== "string" ||
        !branches.has(state.branch_id) || modes.has(state.branch_id) ||
        typeof state.mode !== "string" || !Object.hasOwn(names, state.mode)) {
      throw new Error("Invalid recorded investigation mode");
    }
    branches.get(state.branch_id)!.mode = names[state.mode as keyof typeof names];
    if (state.version !== undefined || state.plan_digest !== undefined) {
      if (!Number.isSafeInteger(state.version) || (state.version as number) < 0 ||
          !(state.plan_digest === null || typeof state.plan_digest === "string" && /^[a-f0-9]{64}$/.test(state.plan_digest)) ||
          state.mode === "Execution" && state.plan_digest === null)
        throw new Error("Invalid investigation version or accepted plan identity");
      branches.get(state.branch_id)!.mode_version = state.version as number;
      branches.get(state.branch_id)!.plan_digest = state.plan_digest as string | null;
    }
    modes.add(state.branch_id);
  }
  const results = resultProjection(value.human_results, session, branches);
  return { session, investigations, results };
}

function resultProjection(value: unknown, session: HumanSnapshot, branches: Map<string, InvestigationView>): ResultArrivalView[] | null {
  if (value === undefined || value === null) return null;
  if (!object(value) || value.schema_version !== 1 || value.read_only !== true || value.head !== session.head ||
      value.session_id !== session.session_id || !Array.isArray(value.arrivals) || value.arrivals.length > 4096)
    throw new Error("Result inbox does not match this session and snapshot revision");
  const ids = new Set<string>();
  return value.arrivals.map((item, index) => {
    if (!object(item) || typeof item.outcome_id !== "string" || !item.outcome_id || ids.has(item.outcome_id) ||
        typeof item.execution_id !== "string" || !item.execution_id || typeof item.branch_id !== "string" || !branches.has(item.branch_id) ||
        item.ordinal !== index + 1 || typeof item.observed_status !== "string" || typeof item.current_execution_status !== "string" ||
        !["seen", "coordinator_accepted", "needs_reconciliation", "anomaly", "acceptance_contested"].every((key) => typeof item[key] === "boolean") ||
        item.acceptance_contested !== (item.coordinator_accepted && item.needs_reconciliation) ||
        item.scientific_agreement !== "not_asserted" || item.scientific_verification !== "not_established_by_arrival" ||
        !Number.isSafeInteger(item.restricted_or_missing_artifact_count) || (item.restricted_or_missing_artifact_count as number) < 0 ||
        !Array.isArray(item.artifacts)) throw new Error("Invalid retained result arrival");
    ids.add(item.outcome_id);
    const artifacts = item.artifacts.map((artifact) => {
      if (!object(artifact) || typeof artifact.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(artifact.sha256) ||
          !Number.isSafeInteger(artifact.size_bytes) || (artifact.size_bytes as number) < 0 || typeof artifact.purpose !== "string" ||
          !["verified", "not_checked_read_bound", "unavailable_or_corrupt"].includes(String(artifact.integrity)))
        throw new Error("Invalid result artifact integrity metadata");
      return {sha256: artifact.sha256, size_bytes: artifact.size_bytes as number, purpose: artifact.purpose,
        integrity: artifact.integrity as string};
    });
    return {outcome_id: item.outcome_id, execution_id: item.execution_id, branch_id: item.branch_id, ordinal: item.ordinal as number,
      seen: item.seen as boolean, observed_status: item.observed_status, current_execution_status: item.current_execution_status,
      coordinator_accepted: item.coordinator_accepted as boolean, needs_reconciliation: item.needs_reconciliation as boolean,
      anomaly: item.anomaly as boolean, acceptance_contested: item.acceptance_contested as boolean, artifacts,
      restricted_or_missing_artifact_count: item.restricted_or_missing_artifact_count as number};
  });
}
