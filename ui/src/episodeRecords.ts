import {conversationBytes, conversationCanonical, conversationHash, conversationId, conversationInteger,
  conversationObject, conversationSha, requireConversation, validConversationContent} from "./rustConversation.ts";
import {adapterDecisionSources, type AdapterSources} from "./adapterDecisionEvidence.ts";

export type EpisodeRecordKind = "observation" | "hypothesis" | "interpretation" | "contradiction" | "decision";
export type EpisodeRecordItem = {accessible: false} | {accessible: true; id: string; kind: EpisodeRecordKind};
export interface EpisodeRecordScope {
  generation: string; session: string; investigation: string; expectedHead?: string; offset?: number; limit?: number;
}
export interface EpisodeRecordPage {
  head: string; generation: string; session: string; investigation: string;
  offset: number; limit: number; totalSlots: number; nextOffset: number | null; items: EpisodeRecordItem[];
}
export type EpisodeRecordSource =
  | {kind: "artifact"; grant_id: string}
  | {kind: "accepted_evaluation"; evaluation_id: string; evaluation_version: 1; grant_id: string}
  | {kind: "native_concept"; preparation_id: string; preparation_version: number; concept_id: string};
export interface EpisodeRecordDependency {
  record_id: string; version: 1; kind: "mechanically_captured" | "declared" | "inferred" | "unknown";
}
export interface EpisodeEvidenceBinding {grantId: string; version: number; digest: string}
export interface EpisodeReviewReason {
  changed: string; via: string; dependencyKind: EpisodeRecordDependency["kind"];
}
export interface EpisodeOpenReview {
  id: string; assessment: string; triggerRecord: string | null; reasons: EpisodeReviewReason[]; source: EpisodeEvidenceBinding | null;
}
export interface EpisodeRecordDetail {
  id: string; kind: EpisodeRecordKind; statement: string; digest: string; documentJson: string;
  openReviewIds: string[]; sources: EpisodeRecordSource[]; dependencies: EpisodeRecordDependency[];
  revises: string | null; citedEvidence: EpisodeEvidenceBinding[]; adapterSources?: AdapterSources;
}

function fields(value: unknown, keys: string) {
  const row = conversationObject(value);
  requireConversation(Object.keys(row).sort().join(",") === keys);
  return row;
}
function kind(value: unknown): EpisodeRecordKind {
  requireConversation(value === "observation" || value === "hypothesis" || value === "interpretation" ||
    value === "contradiction" || value === "decision");
  return value;
}

export function episodeRecordList(value: unknown, scope: EpisodeRecordScope): EpisodeRecordPage {
  const p = fields(value, "generation,head,investigation_id,items,limit,next_offset,offset,read_only,schema,session_id,total_slots");
  const {generation, session, investigation, expectedHead, offset = 0, limit = 32} = scope;
  requireConversation(p.schema === "episode-records/1" && p.read_only === true && conversationId(generation) &&
    conversationId(session) && conversationId(investigation) && p.generation === generation &&
    p.session_id === session && p.investigation_id === investigation && conversationHash(p.head) &&
    (expectedHead === undefined || p.head === expectedHead) && (offset === 0 || expectedHead !== undefined) &&
    conversationInteger(offset) && p.offset === offset && conversationInteger(limit, 1) &&
    limit <= 32 && p.limit === limit && conversationInteger(p.total_slots, offset) && p.total_slots <= 256);
  const end = Math.min(p.total_slots, offset + limit);
  const nextOffset = end < p.total_slots ? end : null;
  requireConversation(p.next_offset === nextOffset && Array.isArray(p.items) && p.items.length === end - offset);
  let previous = "";
  const items = p.items.map((value): EpisodeRecordItem => {
    const row = conversationObject(value);
    if (row.accessible === false) {
      fields(row, "accessible");
      return {accessible: false};
    }
    fields(row, "accessible,kind,record_id");
    requireConversation(row.accessible === true && conversationId(row.record_id) && row.record_id > previous);
    previous = row.record_id;
    return {accessible: true, id: row.record_id, kind: kind(row.kind)};
  });
  return {generation, session, investigation, head: p.head, offset, limit, totalSlots: p.total_slots, nextOffset, items};
}

function source(value: unknown): EpisodeRecordSource {
  const s = conversationObject(value);
  if (s.kind === "artifact") {
    fields(s, "grant_id,kind");
    requireConversation(conversationId(s.grant_id));
    return {kind: s.kind, grant_id: s.grant_id};
  }
  if (s.kind === "accepted_evaluation") {
    fields(s, "evaluation_id,evaluation_version,grant_id,kind");
    requireConversation(conversationId(s.evaluation_id) && s.evaluation_version === 1 && conversationId(s.grant_id));
    return {kind: s.kind, evaluation_id: s.evaluation_id, evaluation_version: 1, grant_id: s.grant_id};
  }
  fields(s, "concept_id,kind,preparation_id,preparation_version");
  requireConversation(s.kind === "native_concept" && conversationId(s.preparation_id) &&
    conversationInteger(s.preparation_version, 1) && typeof s.concept_id === "string" && /^[0-9a-fA-F-]{36}$/.test(s.concept_id));
  return {kind: s.kind, preparation_id: s.preparation_id, preparation_version: s.preparation_version, concept_id: s.concept_id};
}

function dependency(value: unknown): EpisodeRecordDependency {
  const d = fields(value, "kind,record_id,version");
  requireConversation(conversationId(d.record_id) && d.version === 1 &&
    (d.kind === "mechanically_captured" || d.kind === "declared" || d.kind === "inferred" || d.kind === "unknown"));
  return {record_id: d.record_id, version: 1, kind: d.kind};
}

export function episodeOpenReview(value: unknown, scope: EpisodeRecordScope, recordId: string, reviewId: string): EpisodeOpenReview {
  const row = fields(value, "assessment_id,generation,head,investigation_id,read_only,reason_source,reasons,record_id,review_id,schema,session_id,trigger_record_id");
  requireConversation(row.schema === "episode-open-review/1" && row.read_only === true &&
    conversationHash(scope.expectedHead) && row.head === scope.expectedHead && row.generation === scope.generation &&
    row.session_id === scope.session && row.investigation_id === scope.investigation &&
    row.record_id === recordId && row.review_id === reviewId && conversationId(row.assessment_id) &&
    Array.isArray(row.reasons) && row.reasons.length >= 1 && row.reasons.length <= 8);
  const reasons = row.reasons.map((raw): EpisodeReviewReason => {
    const r = fields(raw, "changed_record_id,dependency_kind,via_record_id");
    requireConversation(conversationId(r.changed_record_id) && conversationId(r.via_record_id) &&
      (r.dependency_kind === "declared" || r.dependency_kind === "mechanically_captured" ||
       r.dependency_kind === "inferred" || r.dependency_kind === "unknown"));
    return {changed: r.changed_record_id, via: r.via_record_id, dependencyKind: r.dependency_kind};
  });
  const triggerRecord = row.trigger_record_id;
  requireConversation((triggerRecord === null || conversationId(triggerRecord)) &&
    (row.reason_source === null) === (triggerRecord !== null));
  let source: EpisodeEvidenceBinding | null = null;
  if (row.reason_source !== null) {
    const b = fields(row.reason_source, "artifact_sha256,grant_id,version");
    requireConversation(conversationId(b.grant_id) && conversationInteger(b.version, 1) && conversationHash(b.artifact_sha256));
    source = {grantId: b.grant_id, version: b.version, digest: b.artifact_sha256};
  }
  return {id: reviewId, assessment: row.assessment_id, triggerRecord, reasons, source};
}

export async function episodeRecordDetail(value: unknown, investigation: string, id: string): Promise<EpisodeRecordDetail> {
  const view = fields(value, "document_json,record,review_state");
  const record = fields(view.record, "data,key,kind,version"), review = fields(view.review_state, "data,key,kind,version");
  const data = fields(record.data, "dependencies,document,grant_bindings,investigation_id,kind,record_id,revises,scientific_validity_established,sources");
  const reviewState = fields(review.data, "open_review_ids,record_id");
  requireConversation(conversationId(id) && conversationId(investigation) && record.key === "scientific_record:" + id &&
    record.kind === "scientific_record" && record.version === 1 && data.record_id === id && data.investigation_id === investigation &&
    data.scientific_validity_established === false && review.key === "scientific_review_state:" + id &&
    review.kind === "scientific_review_state" && conversationInteger(review.version, 1) && reviewState.record_id === id);
  const open = reviewState.open_review_ids;
  requireConversation(Array.isArray(open) && open.length <= 16 && open.every(conversationId) && new Set(open).size === open.length);
  const ref = fields(data.document, "sha256,size_bytes"), raw = view.document_json;
  requireConversation(conversationHash(ref.sha256) && conversationInteger(ref.size_bytes, 1) && ref.size_bytes <= 128 * 1024 &&
    typeof raw === "string" && raw.length <= ref.size_bytes && conversationBytes(raw) === ref.size_bytes &&
    await conversationSha(raw) === ref.sha256);
  const doc = fields(JSON.parse(raw), "dependencies,kind,revises,schema_version,sources,statement");
  const recordKind = kind(doc.kind);
  requireConversation(conversationCanonical(doc) === raw && doc.schema_version === 1 && doc.kind === data.kind &&
    validConversationContent(doc.statement) && conversationBytes(doc.statement) <= 32768 &&
    (doc.revises === null || conversationId(doc.revises)) && doc.revises === data.revises &&
    Array.isArray(doc.sources) && doc.sources.length <= 32 && conversationCanonical(doc.sources) === conversationCanonical(data.sources) &&
    Array.isArray(doc.dependencies) && doc.dependencies.length <= 32 &&
    conversationCanonical(doc.dependencies) === conversationCanonical(data.dependencies));
  const sources = doc.sources.map(source), dependencies = doc.dependencies.map(dependency);
  requireConversation(dependencies.every(d => d.record_id !== id) && new Set(dependencies.map(d => d.record_id)).size === dependencies.length);
  requireConversation(Array.isArray(data.grant_bindings) && data.grant_bindings.length <= 64);
  const bindings = new Map<string, EpisodeEvidenceBinding>();
  for (const value of data.grant_bindings) {
    const b = fields(value, "artifact_sha256,grant_id,version");
    requireConversation(conversationId(b.grant_id) && conversationInteger(b.version, 1) &&
      conversationHash(b.artifact_sha256) && !bindings.has(b.grant_id));
    bindings.set(b.grant_id, {grantId: b.grant_id, version: b.version, digest: b.artifact_sha256});
  }
  const citedEvidence = Array.from(new Set(sources.flatMap(s => s.kind === "native_concept" ? [] : [s.grant_id])), grantId => {
    const binding = bindings.get(grantId);
    requireConversation(binding, "A cited scientific artifact lacks its exact source grant.");
    return binding;
  });
  const adapterSources = recordKind === "decision" ? await adapterDecisionSources(investigation, id, citedEvidence) : null;
  return {id, kind: recordKind, digest: ref.sha256, statement: doc.statement, documentJson: raw, ...(adapterSources ? {adapterSources} : {}),
    openReviewIds: [...open], sources, dependencies, revises: doc.revises, citedEvidence};
}
