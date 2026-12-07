import {conversationCanonical, conversationHash, conversationId, conversationInteger,
  conversationObject, conversationSha, requireConversation} from "./rustConversation.ts";
import {trainingLoss, type TrainingLoss} from "./olmoTrainingLoss.ts";

const roles = ["parent", "writer", "read_update2", "read_update3"] as const;
const readers = [["read_update2","boundary2",2], ["read_update3","final3",3]] as const;
export const CHECKPOINT_PACKET_LIMIT = 4 * 1024 * 1024;
export interface RestoredCheckpoint {step: number; reference: string; result: string; receipt: string; receiptHead: string}
export interface CheckpointEvidence {
  generation: string; head: string; sequence: number; campaign: string; checkpoints: RestoredCheckpoint[]; unsettled: string[];
  trainingLoss: TrainingLoss | null;
}

export async function checkpointGrantId(investigation: string) {
  requireConversation(conversationId(investigation));
  return "cx-olmo-qualification-" + await conversationSha(conversationCanonical(["catechism-codex/1", "olmo-qualification", investigation]));
}

export async function verifyCheckpointSelection(raw: unknown, grant: string, investigation: string, sha256: string) {
  const receipt = conversationObject(raw), outcome = conversationObject(receipt.outcome), key = "scientific_grant:" + grant;
  const request = {schema_version: 2, command_id: grant, type: "science.grant", expected_head: null,
    preconditions: {[key]: 0}, payload: {grant_id: grant, investigation_id: investigation, active: true,
      artifact_sha256: sha256, provider_disclosure: false}};
  requireConversation(receipt.command_id === grant && receipt.request_hash === await conversationSha(conversationCanonical(request)) &&
    conversationInteger(receipt.sequence, 1) && conversationHash(receipt.head) && outcome.entity_key === key && outcome.version === 1);
}

export async function parseCheckpointEvidence(bytes: Uint8Array): Promise<CheckpointEvidence> {
  requireConversation(bytes.length > 0 && bytes.length <= CHECKPOINT_PACKET_LIMIT);
  const decoder = new TextDecoder("utf-8", {fatal: true});
  const item = conversationObject(JSON.parse(decoder.decode(bytes))), proof = conversationObject(item.proof);
  const reports = conversationObject(item.results), sources = conversationObject(proof.sources);
  const restores = conversationObject(proof.restorations), published = conversationObject(conversationObject(
    conversationObject(reports.writer).checkpoint_handoff).published);
  requireConversation(item.schema === "olmo-checkpoint-operator-evidence/1" && proof.schema === "olmo-retained-checkpoint-pair/1" &&
    Object.keys(sources).sort().join(",") === [...roles].sort().join(",") &&
    Object.keys(reports).sort().join(",") === "read_update2,read_update3,writer" &&
    Object.keys(restores).sort().join(",") === "read_update2,read_update3" &&
    conversationId(proof.generation) && conversationHash(proof.head) && conversationInteger(proof.sequence, 1) &&
    conversationHash(proof.campaign_sha256) && conversationHash(proof.activation_id));
  // The export codec sorts fields. Verify each original report without reserializing tensors, floats or large integers.
  let end = bytes.length;
  function consume(literal: string) {
    end -= literal.length; // All framing literals are ASCII.
    requireConversation(end >= 0 && decoder.decode(bytes.subarray(end, end + literal.length)) === literal);
  }
  consume('},"schema":"olmo-checkpoint-operator-evidence/1"}');
  for (const role of ["writer", "read_update3", "read_update2"]) {
    const source = conversationObject(sources[role]), count = source.result_bytes;
    requireConversation(conversationInteger(count, 1) && count <= end && conversationHash(source.result_sha256));
    const report = decoder.decode(bytes.subarray(end-count,end));
    requireConversation(report.startsWith("{") && report.endsWith("}") && await conversationSha(report) === source.result_sha256);
    end -= count;
    consume((role === "read_update2" ? ',"results":{' : ",") + JSON.stringify(role) + ":");
  }
  const checkpoints: RestoredCheckpoint[] = [];
  for (const [role, label, step] of readers) {
    const restored = conversationObject(restores[role]), reader = conversationObject(conversationObject(reports[role]).reader);
    const source = conversationObject(sources[role]), reference = restored.reference_id, result = source.result_sha256;
    const receipt = source.readback_command_id, receiptHead = source.readback_receipt_head;
    requireConversation(restored.completed_updates === step && reader.completed_updates === step &&
      typeof reference === "string" && /^backend_checkpoint_[a-f0-9]{64}$/.test(reference) && reference === reader.reference_id &&
      reference === conversationObject(published[label]).reference_id && restored.result_sha256 === result && conversationHash(result) &&
      conversationId(source.attempt_id) && conversationHash(receiptHead) &&
      receipt === "olmo-readback-" + await conversationSha("olmo-" + role + "-start-" + source.attempt_id));
    checkpoints.push({step, reference, result, receipt: String(receipt), receiptHead});
  }
  const unsettled = conversationObject(proof.four_role_accounting).unsettled_roles;
  const pending: string[] = [];
  for (const role of roles) {
    const state = conversationObject(sources[role]).attempt_financially_settled;
    requireConversation(typeof state === "boolean");
    if (!state) pending.push(role);
  }
  requireConversation(checkpoints[0].reference !== checkpoints[1].reference && Array.isArray(unsettled) &&
    unsettled.every(r => typeof r === "string") && unsettled.length === pending.length && new Set(unsettled).size === pending.length && pending.every(role => unsettled.includes(role)));
  const writerHash = conversationObject(sources.writer).result_sha256;
  requireConversation(conversationHash(writerHash));
  return {generation: proof.generation, head: proof.head, sequence: proof.sequence, campaign: proof.campaign_sha256,
    checkpoints, unsettled, trainingLoss: trainingLoss(conversationObject(reports.writer), writerHash)};
}
