import type { ContextRequest } from "./contextRequests.ts";
import { parseFutureSelection, contextIds, contextInt, SELECTION_SCHEMA, type FutureSelection } from "./futureContextSelection.ts";

export const MAX_CONTEXT_BYTES = 4194304;
type SourceRef = {session_id: string; message_id: string; branch_id: string | null; ordinal: number} |
  {sha256: string} | {session_id: string; batch_version: number; call_ref_sha256: string};
export interface ContextItem {
  id: string;
  kind: "human_message" | "evidence" | "tool_result";
  label: string;
  source_ref: SourceRef;
  source_sha256: string;
  source_bytes: number;
  available: true;
  selected: boolean;
  omission_reason: null | "not_in_request";
  occurrences: {message_index: number; content_path: (string | number)[]; json_value_bytes: number}[];
  selectable: false;
  selection?: {pinned: boolean; excluded_from_optional_supplement: boolean; locked_history_occurrence: boolean; prior_exposure_revoked: false};
}
export interface LegacyRequestContext {
  schema: "request-context/1";
  human_session_id: string;
  execution_id: string;
  attempt_id: string;
  request_sha256: string;
  request_session_version: number;
  head: string;
  read_only: true;
  dispatch_authorized: false;
  retry_authorized: false;
  selection_supported: false;
  availability: "available" | "unavailable";
  reason: null | "manifest_not_retained";
  prepared_at_head: string | null;
  manifest_sha256: string | null;
  request_bytes: number | null;
  delivery: {state: "prepared" | "acknowledgement_unknown" | "request_acknowledged"; outcome_id: string | null};
  coverage: {candidate_universe: "immutable_scope_and_owned_result_grants";
    visible_occurrences: "typed_human_inputs_initial_evidence_and_tool_results";
    private_protocol: "not_exposed"; complete_prompt_visible: false};
  items: ContextItem[];
}
export interface EffectiveSelection {
  schema: typeof SELECTION_SCHEMA; revision: number; selection_sha256: string; applied_session_version: number;
  pins: string[]; excludes: string[]; supplemental_ids: string[]; locked_present: string[];
  prior_exposure_revoked: false; protocol_locked: true;
}
export interface CurrentRequestContext extends Omit<LegacyRequestContext, "schema" | "selection_supported" | "coverage"> {
  schema: "request-context/2"; selection_supported: boolean;
  selection_not_supported_reason: null | "legacy_source_contract" | "destination_not_supported" |
    "fork_selection_not_supported" | "initial_request_selection_not_supported";
  selection_coverage: "owned_discussion_followup_evidence_only";
  coverage: Omit<LegacyRequestContext["coverage"], "visible_occurrences"> & {
    visible_occurrences: "typed_human_inputs_evidence_tool_results_and_optional_evidence"};
  effective_selection: EffectiveSelection | null; future_selection: FutureSelection | null;
}
export type RequestContext = LegacyRequestContext | CurrentRequestContext;
export type ContextInspection = {phase: "idle" | "unsupported"} | {phase: "loading"} |
  {phase: "error"; message: string} | {phase: "ready"; value: RequestContext};
export interface ExpectedContext {
  owner: string; request: Pick<ContextRequest, "execution_id" | "attempt_id" | "request_sha256"> &
    Partial<Pick<ContextRequest, "investigator_id">>; head: string; schema?: "request-context/1" | "request-context/2";
}
const object = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const hash = (x: unknown): x is string => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
const id = (x: unknown): x is string => typeof x === "string" && /^[A-Za-z0-9_.:-]{1,200}$/.test(x);
const integer = (x: unknown, min = 0, max = MAX_CONTEXT_BYTES): x is number => Number.isSafeInteger(x) &&
  (x as number) >= min && (x as number) <= max;
function require(value: unknown): asserts value {
  if (!value) throw new Error("Request context could not be verified for this owner, attempt and snapshot. Refresh the snapshot.");
}
function keys(value: unknown, names: string[]): asserts value is Record<string, unknown> {
  require(object(value) && Object.keys(value).length === names.length && names.every(k=>Object.hasOwn(value,k)));
}

/** Capability is an exact query contract, not execution or selection permission. */
export function requestContextSupported(snapshot: unknown): boolean {
  if (!object(snapshot)) return false;
  const value = snapshot.supported_request_context;
  return object(value) && value.query === "/api/request-context/{execution_id}" && value.source_body_accessor === false &&
    (Object.keys(value).length === 4 && value.schema === "request-context/1" && value.selection_supported === false ||
      Object.keys(value).length === 5 && value.schema === "request-context/2" && value.selection_supported === true &&
      value.selection_coverage === "owned_discussion_followup_evidence_only");
}
export function requestContextSchema(snapshot: unknown): ExpectedContext["schema"] {
  if (!requestContextSupported(snapshot) || !object(snapshot) || !object(snapshot.supported_request_context)) return undefined;
  return snapshot.supported_request_context.schema as ExpectedContext["schema"];
}

function path(value: unknown): (string | number)[] {
  require(Array.isArray(value));
  const prefix = value[0] === "content_json" ? 1 :
    value[0] === "content" && integer(value[1]) && value[2] === "content_json" ? 3 : -1;
  require(prefix !== -1);
  const tail = value.slice(prefix);
  require(tail.length === 0 || prefix === 1 && tail.length === 1 && ["question","text"].includes(tail[0]) ||
    prefix === 1 && tail.length === 2 && tail[0] === "evidence" && integer(tail[1]) ||
    tail.length === 4 && tail[0] === "content" && tail[1] === "data" && tail[2] === "artifacts" && integer(tail[3]));
  return [...value];
}

function item(raw: unknown, owner: string): ContextItem {
  keys(raw,["id","kind","label","source_ref","source_sha256","source_bytes","available","selected",
    "omission_reason","occurrences","selectable"]);
  require(typeof raw.id === "string" && /^context_[a-f0-9]{64}$/.test(raw.id) && hash(raw.source_sha256) &&
    integer(raw.source_bytes,0,Number.MAX_SAFE_INTEGER) && raw.available === true && raw.selectable === false &&
    typeof raw.selected === "boolean" && Array.isArray(raw.occurrences) && raw.occurrences.length <= MAX_CONTEXT_BYTES);
  let source: SourceRef;
  if (raw.kind === "human_message") {
    require(raw.label === "Owner message");
    keys(raw.source_ref,["session_id","message_id","branch_id","ordinal"]);
    const s = raw.source_ref;
    require(s.session_id === owner && id(s.message_id) && (s.branch_id === null || id(s.branch_id)) && integer(s.ordinal,1,4096));
    source = {session_id:owner,message_id:s.message_id,branch_id:s.branch_id,ordinal:s.ordinal};
  } else if (raw.kind === "evidence") {
    require(raw.label === "Permitted evidence"); keys(raw.source_ref,["sha256"]);
    require(hash(raw.source_ref.sha256) && raw.source_ref.sha256 === raw.source_sha256);
    source = {sha256:raw.source_ref.sha256};
  } else {
    require(raw.kind === "tool_result" && raw.label === "Owned tool result");
    keys(raw.source_ref,["session_id","batch_version","call_ref_sha256"]);
    const s = raw.source_ref;
    require(id(s.session_id) && integer(s.batch_version,1,100000) && hash(s.call_ref_sha256));
    source = {session_id:s.session_id,batch_version:s.batch_version,call_ref_sha256:s.call_ref_sha256};
  }
  const occurrences = raw.occurrences.map(value=>{
    keys(value,["message_index","content_path","json_value_bytes"]);
    require(integer(value.message_index) && integer(value.json_value_bytes));
    return {message_index:value.message_index,content_path:path(value.content_path),json_value_bytes:value.json_value_bytes};
  });
  require(raw.selected === (occurrences.length > 0) && raw.omission_reason === (raw.selected ? null : "not_in_request"));
  return {id:raw.id,kind:raw.kind,label:raw.label as string,source_ref:source,source_sha256:raw.source_sha256,
    source_bytes:raw.source_bytes,available:true,selected:raw.selected,omission_reason:raw.omission_reason as ContextItem["omission_reason"],
    occurrences,selectable:false};
}

/** Construct a closed DTO. Never spread request JSON or provider continuation. */
export function parseRequestContext(raw: unknown, expected: ExpectedContext): RequestContext {
  if (expected.schema !== undefined) require(object(raw) && raw.schema === expected.schema);
  if (object(raw) && raw.schema === "request-context/2") return currentContext(raw, expected);
  return legacyContext(raw, expected);
}
function legacyContext(raw: unknown, expected: ExpectedContext): LegacyRequestContext {
  keys(raw,["schema","human_session_id","execution_id","attempt_id","request_sha256","request_session_version",
    "head","read_only","dispatch_authorized","retry_authorized","selection_supported","availability","reason",
    "prepared_at_head","manifest_sha256","request_bytes","delivery","coverage","items"]);
  require(id(expected.owner) && id(expected.request.execution_id) && id(expected.request.attempt_id) &&
    hash(expected.request.request_sha256) && hash(expected.head) && raw.schema === "request-context/1" &&
    raw.human_session_id === expected.owner && raw.execution_id === expected.request.execution_id &&
    raw.attempt_id === expected.request.attempt_id && raw.request_sha256 === expected.request.request_sha256 &&
    raw.head === expected.head && raw.read_only === true && raw.dispatch_authorized === false &&
    raw.retry_authorized === false && raw.selection_supported === false && integer(raw.request_session_version,1,100000));
  keys(raw.coverage,["candidate_universe","visible_occurrences","private_protocol","complete_prompt_visible"]);
  require(raw.coverage.candidate_universe === "immutable_scope_and_owned_result_grants" &&
    raw.coverage.visible_occurrences === "typed_human_inputs_initial_evidence_and_tool_results" &&
    raw.coverage.private_protocol === "not_exposed" && raw.coverage.complete_prompt_visible === false);
  keys(raw.delivery,["state","outcome_id"]);
  require(["prepared","acknowledgement_unknown","request_acknowledged"].includes(raw.delivery.state as string) &&
    (raw.delivery.outcome_id === null || id(raw.delivery.outcome_id)) &&
    (raw.delivery.state === "request_acknowledged" ? id(raw.delivery.outcome_id) : raw.delivery.outcome_id === null));
  require(Array.isArray(raw.items) && raw.items.length <= 4096 && JSON.stringify(raw).length <= MAX_CONTEXT_BYTES+16384);
  const items = raw.items.map(value=>item(value,expected.owner));
  require(new Set(items.map(x=>x.id)).size === items.length);
  if (raw.availability === "unavailable") {
    require(raw.reason === "manifest_not_retained" && raw.prepared_at_head === null && raw.manifest_sha256 === null &&
      raw.request_bytes === null && items.length === 0 && raw.delivery.state === "acknowledgement_unknown" && raw.delivery.outcome_id === null);
  } else {
    require(raw.availability === "available" && raw.reason === null && hash(raw.prepared_at_head) &&
      hash(raw.manifest_sha256) && integer(raw.request_bytes,1));
  }
  return {schema:"request-context/1",human_session_id:expected.owner,execution_id:expected.request.execution_id,
    attempt_id:expected.request.attempt_id,request_sha256:expected.request.request_sha256,
    request_session_version:raw.request_session_version,head:expected.head,read_only:true,dispatch_authorized:false,
    retry_authorized:false,selection_supported:false,availability:raw.availability as RequestContext["availability"],
    reason:raw.reason as RequestContext["reason"],prepared_at_head:raw.prepared_at_head as string|null,
    manifest_sha256:raw.manifest_sha256 as string|null,request_bytes:raw.request_bytes as number|null,
    delivery:{state:raw.delivery.state as RequestContext["delivery"]["state"],outcome_id:raw.delivery.outcome_id as string|null},
    coverage:{candidate_universe:"immutable_scope_and_owned_result_grants",
      visible_occurrences:"typed_human_inputs_initial_evidence_and_tool_results",private_protocol:"not_exposed",complete_prompt_visible:false},items};
}

function effectiveSelection(raw: unknown, version: number): EffectiveSelection | null {
  if (raw === null) return null;
  keys(raw, ["schema", "revision", "selection_sha256", "applied_session_version", "pins", "excludes",
    "supplemental_ids", "locked_present", "prior_exposure_revoked", "protocol_locked"]);
  const pins = contextIds(raw.pins), excludes = contextIds(raw.excludes), supplemental = contextIds(raw.supplemental_ids);
  // Up to 128 pins plus 128 exclusions may already occur in immutable history.
  require(Array.isArray(raw.locked_present) && raw.locked_present.length <= 256 &&
    raw.locked_present.every(hash) && raw.locked_present.every((x, i, a) => i === 0 || a[i - 1] < x));
  const locked = [...raw.locked_present] as string[];
  require(raw.schema === SELECTION_SCHEMA && contextInt(raw.revision, 1, 256) && hash(raw.selection_sha256) &&
    contextInt(raw.applied_session_version, 2, version) && raw.prior_exposure_revoked === false && raw.protocol_locked === true &&
    !pins.some(x => excludes.includes(x)) && supplemental.every(x => pins.includes(x) && !locked.includes(x)) &&
    locked.every(x => pins.includes(x) || excludes.includes(x)) &&
    pins.every(x => supplemental.includes(x) || locked.includes(x)));
  return {schema: SELECTION_SCHEMA, revision: raw.revision, selection_sha256: raw.selection_sha256,
    applied_session_version: raw.applied_session_version, pins, excludes, supplemental_ids: supplemental,
    locked_present: locked, prior_exposure_revoked: false, protocol_locked: true};
}

/** Separate closed v3 producer DTO; no extension/backfill of the legacy contract. */
function currentContext(raw: Record<string, unknown>, expected: ExpectedContext): CurrentRequestContext {
  const extra = ["selection_not_supported_reason", "selection_coverage", "effective_selection", "future_selection"];
  const common = ["schema", "human_session_id", "execution_id", "attempt_id", "request_sha256", "request_session_version",
    "head", "read_only", "dispatch_authorized", "retry_authorized", "selection_supported", "availability", "reason",
    "prepared_at_head", "manifest_sha256", "request_bytes", "delivery", "coverage", "items"];
  keys(raw, [...common, ...extra]);
  require(id(expected.request.investigator_id) && typeof raw.selection_supported === "boolean" &&
    raw.selection_coverage === "owned_discussion_followup_evidence_only" &&
    (raw.selection_supported ? raw.selection_not_supported_reason === null :
      ["legacy_source_contract", "destination_not_supported", "fork_selection_not_supported",
        "initial_request_selection_not_supported"].includes(raw.selection_not_supported_reason as string)));
  keys(raw.coverage, ["candidate_universe", "visible_occurrences", "private_protocol", "complete_prompt_visible"]);
  require(raw.coverage.visible_occurrences === "typed_human_inputs_evidence_tool_results_and_optional_evidence");
  require(Array.isArray(raw.items));
  const selections = new Map<string, NonNullable<ContextItem["selection"]>>();
  const commonItems = raw.items.map(value => {
    require(object(value));
    if (value.kind !== "evidence") {
      if (value.kind === "tool_result") require(object(value.source_ref) && value.source_ref.session_id === expected.request.investigator_id);
      return value; // Legacy structural validator still rejects any unknown fields.
    }
    keys(value, ["id", "kind", "label", "source_ref", "source_sha256", "source_bytes", "available", "selected",
      "omission_reason", "occurrences", "selectable", "selection"]);
    keys(value.selection, ["pinned", "excluded_from_optional_supplement", "locked_history_occurrence", "prior_exposure_revoked"]);
    const s = value.selection;
    require(typeof s.pinned === "boolean" && typeof s.excluded_from_optional_supplement === "boolean" &&
      typeof s.locked_history_occurrence === "boolean" && s.prior_exposure_revoked === false &&
      !(s.pinned && s.excluded_from_optional_supplement) && (!s.locked_history_occurrence || value.selected === true));
    selections.set(value.id as string, {pinned: s.pinned, excluded_from_optional_supplement: s.excluded_from_optional_supplement,
      locked_history_occurrence: s.locked_history_occurrence, prior_exposure_revoked: false});
    return Object.fromEntries(Object.entries(value).filter(([k]) => k !== "selection"));
  });
  // Reuse only explicitly selected common-field checks. V2-only fields were
  // checked above; they are not accepted by the legacy parser.
  const commonValue = legacyContext({...Object.fromEntries(common.map(k => [k, raw[k]])),
    schema: "request-context/1", selection_supported: false, items: commonItems,
    coverage: {...raw.coverage, visible_occurrences: "typed_human_inputs_initial_evidence_and_tool_results"}}, expected);
  require(JSON.stringify(raw).length <= MAX_CONTEXT_BYTES + 16384);
  const effective = effectiveSelection(raw.effective_selection, commonValue.request_session_version);
  const items = commonValue.items.map(value => {
    if (value.kind !== "evidence") return value;
    const s = selections.get(value.id)!;
    require(s.pinned === !!effective?.pins.includes(value.source_sha256) &&
      s.excluded_from_optional_supplement === !!effective?.excludes.includes(value.source_sha256));
    if (s.pinned || s.excluded_from_optional_supplement)
      require(s.locked_history_occurrence === !!effective?.locked_present.includes(value.source_sha256));
    if (effective?.supplemental_ids.includes(value.source_sha256)) require(value.selected && !s.locked_history_occurrence);
    return {...value, selection: s};
  });
  if (effective) require([...effective.pins, ...effective.excludes].every(sha =>
    items.some(x => x.kind === "evidence" && x.source_sha256 === sha)));
  const future = raw.future_selection === null ? null : parseFutureSelection(raw.future_selection,
    expected.owner, expected.request.investigator_id, expected.head, commonValue.request_session_version);
  if (future && effective) {
    require(future.effective && future.effective.revision >= effective.revision &&
      future.effective.applied_version! >= effective.applied_session_version);
    if (future.effective.revision === effective.revision) require(
      future.effective.applied_version === effective.applied_session_version &&
      JSON.stringify(future.effective.pins) === JSON.stringify(effective.pins) &&
      JSON.stringify(future.effective.excludes) === JSON.stringify(effective.excludes));
  }
  if (raw.availability === "unavailable") require(raw.selection_not_supported_reason === "legacy_source_contract" && !effective && !future);
  else require(raw.selection_not_supported_reason !== "legacy_source_contract");
  if (["destination_not_supported", "fork_selection_not_supported"].includes(raw.selection_not_supported_reason as string)) require(future === null);
  // Historical initial support=false does not deny an independently validated
  // current future selection. No current state is synthesized when it is null.
  return {...commonValue, schema: "request-context/2", selection_supported: raw.selection_supported,
    selection_not_supported_reason: raw.selection_not_supported_reason as CurrentRequestContext["selection_not_supported_reason"],
    selection_coverage: "owned_discussion_followup_evidence_only", items, effective_selection: effective, future_selection: future,
    coverage: {...commonValue.coverage, visible_occurrences: "typed_human_inputs_evidence_tool_results_and_optional_evidence"}};
}
