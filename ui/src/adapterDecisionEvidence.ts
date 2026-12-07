import type {EpisodeEvidenceBinding} from "./episodeRecords.ts";
import {conversationCanonical, conversationSha} from "./rustConversation.ts";

const roles = ["selection", "candidate", "protocol", "readback"] as const;
type Role = typeof roles[number];
export type AdapterSources = Record<Role, EpisodeEvidenceBinding>;
export const adapterSourceLabels: Record<Role, string> = {
  selection: "Training selection", candidate: "Child model receipt",
  protocol: "Predeclared development cases", readback: "Development comparison",
};

/** Mirrors the immutable IDs in catechism_adoption.py. An unrelated decision keeps generic links. */
export async function adapterDecisionSources(investigation: string, id: string, bindings: EpisodeEvidenceBinding[]): Promise<AdapterSources | null> {
  if (!/^cx-fork-decision-[a-f0-9]{64}$/.test(id) || bindings.length !== 7) return null;
  const [selection, candidate, protocol, readback] = bindings;
  const sources = {selection, candidate, protocol, readback};
  const derived = async (kind: string, parts: string[]) =>
    "cx-" + kind + "-" + await conversationSha(conversationCanonical(["catechism-codex/1", kind, investigation, ...parts]));
  if (id !== await derived("fork-decision", [candidate.digest])) return null;
  for (const role of roles) {
    const binding = sources[role];
    if (binding.version !== 1 || binding.grantId !== await derived("fork-source", [role, binding.digest])) return null;
  }
  return sources;
}

/** Link a verified training selection to the decision input cited by this adoption record. */
export function trainingRespondsTo(bytes: Uint8Array, scope: {generation: string; session: string; investigation: string},
  citations: EpisodeEvidenceBinding[]): EpisodeEvidenceBinding | null {
  if (bytes.length > 262144 || citations.length !== 7) return null;
  try {
    const selection = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(bytes));
    if (selection.schema !== "catechism-local-learn-selection/1" || selection.episode?.generation !== scope.generation ||
      selection.episode?.session_id !== scope.session || selection.episode?.investigation_id !== scope.investigation) return null;
    // The decision publisher cites its four receipts first, then the decision, result and revision.
    const training = citations.slice(4);
    const refs: unknown = selection.intervention?.evidence;
    if (selection.responds_to_sha256 !== training[0].digest || new Set(training.map(b => b.digest)).size !== 3 ||
      !Array.isArray(refs) || refs.length !== 3 ||
      !training.every(b => refs.some(r => r?.visibility === "evidence" && r.sha256 === b.digest))) return null;
    return training[0];
  } catch {return null;}
}

export interface AdapterCaseRows {
  passed: boolean;
  cases: {id: string; role: string; parent: string; child: string; disabled: string; parentCorrect: boolean; childCorrect: boolean}[];
}

/** Display fields from an already digest-verified, decision-bound report. Never authorize adoption here. */
export function adapterCaseRows(bytes: Uint8Array, sources: AdapterSources): AdapterCaseRows | null {
  if (bytes.length > 2 * 1024 * 1024) return null;
  try {
    const report = JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(bytes));
    if (!["catechism-adapter-development-readback/2","catechism-adapter-development-readback/3"].includes(report.schema) ||
      report.selection_sha256 !== sources.selection.digest || report.candidate_sha256 !== sources.candidate.digest ||
      report.protocol_sha256 !== sources.protocol.digest || typeof report.development_passed !== "boolean" ||
      !Array.isArray(report.cases) || report.cases.length < 2 || report.cases.length > 128) return null;
    const cases: AdapterCaseRows["cases"] = [];
    for (const row of report.cases) {
      if (typeof row.id !== "string" || !/^[A-Za-z0-9_.-]{1,100}$/.test(row.id) ||
        !["development","preservation"].includes(row.role) || typeof row.parent_correct !== "boolean" ||
        typeof row.child_correct !== "boolean" ||
        ![row.parent, row.child, row.adapter_off].every(output => typeof output?.text === "string")) return null;
      cases.push({id:row.id, role:row.role, parent:row.parent.text, child:row.child.text, disabled:row.adapter_off.text,
        parentCorrect:row.parent_correct, childCorrect:row.child_correct});
    }
    if (new Set(cases.map(row => row.id)).size !== cases.length || new Set(cases.map(row => row.role)).size !== 2) return null;
    return {passed:report.development_passed, cases};
  } catch {return null;}
}
