import {conversationObject, requireConversation, type ConversationInfo} from "./rustConversation.ts";

export const SETUP_STEPS = ["create_assets", "create_scratch", "create_publication", "seed_assets", "prepare", "verify"] as const;
const actions = ["not_started", "consumed", "unresolved", "observed"] as const;
const roles = ["storage", "prepare", "verify", "prepare_recovery", "mount_layout",
  "corrected_scratch", "corrected_publication", "corrected_prepare", "corrected_verify",
  "paired_volume", "public_workspace_prepare", "public_workspace_verify", "marker_metadata",
  "bound_workspace_prepare", "bound_workspace_verify"] as const;
const statuses = ["queued", "dispatching", "running", "uncertain", "completed", "failed", "refused", "cancelled_unsent"] as const;
type Action = typeof actions[number];
interface Step {
  step: typeof SETUP_STEPS[number]; original: Action; recovery: Exclude<Action, "not_started"> | null;
  verifiedVia: "original" | "recovery" | "corrected_workspace" | "public_workspace" | "bound_workspace" | null;
}
interface Obligation {
  role: typeof roles[number]; status: typeof statuses[number]; held: string; settled: string; needsReconciliation: boolean;
  releaseSha256?: string;
}
export interface OlmoSetupProgress {
  generation: string; head: string; sequence: number; paused: boolean | null;
  setup: null | {verifiedSteps: number; totalSteps: number; steps: Step[]; obligations: Obligation[]};
}
function member<T extends string>(value: unknown, choices: readonly T[]): value is T {
  return typeof value === "string" && choices.some(choice => choice === value);
}
const amount = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9][0-9]{0,38})$/.test(v);

/** Keep only the defined public snapshot. The response must match both surrounding authority reads. */
export function parseOlmoSetupProgress(raw: unknown, snapshot: ConversationInfo): OlmoSetupProgress {
  const data = conversationObject(raw);
  requireConversation(data.schema === "olmo-setup-progress/1" && data.generation === snapshot.generation &&
    data.head === snapshot.head && data.sequence === snapshot.sequence && (typeof data.paused === "boolean" || data.paused === null));
  const position = {generation: snapshot.generation, head: snapshot.head, sequence: snapshot.sequence, paused: data.paused};
  if (data.setup === null) return {...position, setup: null};
  const setup = conversationObject(data.setup);
  requireConversation(setup.total_steps === SETUP_STEPS.length && Array.isArray(setup.steps) && setup.steps.length === SETUP_STEPS.length &&
    Array.isArray(setup.obligations) && setup.obligations.length >= 3 && setup.obligations.length <= roles.length);
  const obligations = setup.obligations.map((item): Obligation => {
    const row = conversationObject(item);
    requireConversation(member(row.role, roles) && member(row.status, statuses) && amount(row.held_nano_usd) &&
      amount(row.settled_nano_usd) && typeof row.needs_reconciliation === "boolean");
    const bound = row.role === "bound_workspace_prepare" || row.role === "bound_workspace_verify";
    if (bound) requireConversation(typeof row.release_sha256 === "string" && /^[0-9a-f]{64}$/.test(row.release_sha256));
    return {role: row.role, status: row.status, held: row.held_nano_usd, settled: row.settled_nano_usd,
      needsReconciliation: row.needs_reconciliation, ...(bound ? {releaseSha256: row.release_sha256 as string} : {})};
  });
  const byRole = new Map(obligations.map(row => [row.role, row]));
  requireConversation(byRole.size === obligations.length && byRole.has("storage") && byRole.has("prepare") && byRole.has("verify"));
  const cold = byRole.get("bound_workspace_verify");
  if (cold) {
    const prepare = byRole.get("bound_workspace_prepare");
    requireConversation(prepare?.status === "completed" && prepare.releaseSha256 === cold.releaseSha256);
  }
  const steps = setup.steps.map((item, index): Step => {
    const row = conversationObject(item), step = SETUP_STEPS[index];
    requireConversation(row.step === step && member(row.original, actions) &&
      (row.recovery === null || member(row.recovery, ["consumed", "unresolved", "observed"] as const)));
    const workspaceStep = step === "prepare" || step === "verify";
    const corrected = workspaceStep && byRole.get(`corrected_${step}`)?.status === "completed";
    const publicWorkspace = workspaceStep && byRole.get(`public_workspace_${step}`)?.status === "completed";
    const boundWorkspace = workspaceStep && byRole.get(`bound_workspace_${step}`)?.status === "completed";
    const verifiedVia = row.original === "observed" ? "original" : row.recovery === "observed" ? "recovery" :
      corrected ? "corrected_workspace" : publicWorkspace ? "public_workspace" : boundWorkspace ? "bound_workspace" : null;
    requireConversation(row.verified_via === verifiedVia && (row.recovery === null ||
      (row.original !== "not_started" && (step === "seed_assets" || step === "prepare"))));
    return {step, original: row.original, recovery: row.recovery, verifiedVia};
  });
  const verifiedSteps = steps.filter(row => row.verifiedVia !== null).length;
  requireConversation(setup.verified_steps === verifiedSteps &&
    byRole.has("prepare_recovery") === steps.some(row => row.step === "prepare" && row.recovery !== null));
  return {...position, setup: {verifiedSteps, totalSteps: SETUP_STEPS.length, steps, obligations}};
}
