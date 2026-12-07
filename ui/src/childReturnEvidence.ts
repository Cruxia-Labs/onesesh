import {conversationCanonical as canonical, conversationHash as hash, conversationId as id,
  conversationInteger as integer, conversationObject as obj, conversationSha as sha,
  requireConversation as need} from "./rustConversation.ts";
import type {EpisodeEvidenceBinding} from "./episodeRecords.ts";

export type ChildReturnView = {
  caseName: string; model: string; instrument: string; authorizedBy: string; executedBy: string;
  result: string; answer: string; checkDigest: string; responseDigest: string; receiptHead: string;
};

export async function childReturnGrant(investigation: string) {
  need(id(investigation));
  return "cx-child-followthrough-" + await sha(canonical(["catechism-codex/1", "child-followthrough", investigation]));
}

type Scope = {session: string; investigation: string; generation: string};
type Reads = {
  grant: (key: string) => Promise<unknown>;
  context: (id: string) => Promise<unknown>;
  receipt: (command: string) => Promise<unknown>;
  evidence: (binding: EpisodeEvidenceBinding) => Promise<Uint8Array>;
};

function original(bytes: Uint8Array, size: unknown) {
  need(bytes.length === size);
  const text = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
  const value = obj(JSON.parse(text));
  need(canonical(value) === text);
  return value;
}

export async function readChildReturn(scope: Scope, reads: Reads): Promise<ChildReturnView | null> {
  need(id(scope.session) && id(scope.investigation) && id(scope.generation));
  const grantId = await childReturnGrant(scope.investigation), key = "scientific_grant:" + grantId;
  const grantRaw = await reads.grant(key);
  if (grantRaw === null) return null;
  const row = obj(grantRaw), data = obj(row.data);
  need(row.key === key && row.kind === "scientific_grant" && data.grant_id === grantId &&
    data.investigation_id === scope.investigation && typeof data.active === "boolean");
  if (!data.active || row.version !== 1 || data.provider_disclosure !== false) return null;
  need(hash(data.artifact_sha256) && integer(data.size_bytes, 1) && data.size_bytes <= 8 * 1024 * 1024);
  const archive = original(await reads.evidence({grantId, version: 1, digest: data.artifact_sha256}), data.size_bytes);
  const arm = obj(archive.arm), reply = obj(archive.reply), check = obj(reply.result_grant);
  need(archive.schema === "catechism-retained-child-return/1" && archive.generation === scope.generation &&
    hash(archive.verified_at_head) && arm.session_id === scope.session && arm.investigation_id === scope.investigation &&
    id(arm.context_id) && reply.schema === "catechism-child-check-response/1" &&
    (reply.case === "primary" || reply.case === "companion") && typeof reply.model_id === "string" && reply.model_id.length > 0 &&
    typeof reply.decoded_text === "string" && hash(reply.response_sha256) && hash(reply.prompt_sha256) && hash(reply.context_sha256) &&
    hash(reply.cohort_manifest_sha256) && hash(reply.proposal_sha256) && hash(reply.score_commitment_sha256) &&
    id(check.grant_id) && hash(check.sha256) && integer(check.version, 1) && integer(check.size_bytes, 1) && check.size_bytes <= 256 * 1024);

  // Verify the original Python retention command, including the versions of every input grant.
  const contextKey = "research_context:" + arm.context_id, saved = obj(await reads.context(arm.context_id));
  const context = obj(saved.context);
  need(context.key === contextKey && context.kind === "research_context");
  const bindings = obj(obj(context.data).bindings);
  need(bindings.investigation_id === scope.investigation && bindings.human_session_id === scope.session && Array.isArray(bindings.grant_bindings));
  const versions = new Map<string, number>();
  for (const entry of bindings.grant_bindings) {
    const src = obj(entry);
    need(id(src.grant_id) && integer(src.version, 1) && !versions.has(src.grant_id));
    versions.set(src.grant_id, src.version);
  }
  need(check.grant_id !== grantId && (!versions.has(check.grant_id) || versions.get(check.grant_id) === check.version));
  versions.set(check.grant_id, check.version);
  const sources = [...versions.keys()].sort();
  const preconditions: Record<string, number> = {[key]: 0};
  for (const [source, version] of versions) preconditions["scientific_grant:" + source] = version;
  const command = {schema_version: 2, command_id: grantId, type: "science.grant", expected_head: archive.verified_at_head,
    preconditions, payload: {grant_id: grantId, investigation_id: scope.investigation, active: true,
      artifact_sha256: data.artifact_sha256, provider_disclosure: false, source_grant_ids: sources}};
  const receipt = obj(await reads.receipt(grantId)), outcome = obj(receipt.outcome);
  need(receipt.command_id === grantId && receipt.request_hash === await sha(canonical(command)) &&
    integer(receipt.sequence, 1) && hash(receipt.head) && outcome.entity_key === key && outcome.version === 1);

  const checked = original(await reads.evidence({grantId: check.grant_id, version: check.version, digest: check.sha256}), check.size_bytes);
  need(Object.keys(checked).sort().join(",") === "authorized_by,cohort_manifest_sha256,executed_by,instrument,proposal_sha256,result,schema,score_commitment_sha256" &&
    checked.schema === "catechism-supervised-check-result/1" && checked.cohort_manifest_sha256 === reply.cohort_manifest_sha256 &&
    checked.proposal_sha256 === reply.proposal_sha256 && checked.score_commitment_sha256 === reply.score_commitment_sha256 &&
    typeof checked.result === "string" && checked.result.length > 0 && typeof checked.instrument === "string" &&
    typeof checked.authorized_by === "string" && typeof checked.executed_by === "string" &&
    [checked.instrument, checked.authorized_by, checked.executed_by].every(label => label.trim() && [...label].length <= 256));
  return {caseName: reply.case, model: reply.model_id, instrument: checked.instrument, authorizedBy: checked.authorized_by,
    executedBy: checked.executed_by, result: checked.result, answer: reply.decoded_text, checkDigest: check.sha256,
    responseDigest: reply.response_sha256, receiptHead: receipt.head};
}
