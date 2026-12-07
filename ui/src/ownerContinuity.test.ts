import assert from "node:assert/strict";
import test from "node:test";
import { continuityState, custodyLabels, exactReservation, parseOwnerContinuity, workStateLabels } from "./ownerContinuity.ts";
import { continuityFixture, continuityIdentity } from "../tests/continuity147.fixture.ts";

const parse = (value: unknown) => parseOwnerContinuity(value, continuityIdentity);
const change = (mutate: (value: ReturnType<typeof continuityFixture>) => void) => {
  const value = continuityFixture(); mutate(value); return value;
};

test("complete projection retains separate custody facts, plans, work and unseen results without mutations", () => {
  const raw = continuityFixture(), before = JSON.stringify(raw), value = parse(raw);
  assert.equal(JSON.stringify(raw), before);
  assert.deepEqual(value, raw);
  assert.notEqual(value.investigations[0].accepted_plan, raw.investigations[0].accepted_plan);
  assert.equal(value.results.filter((row) => !row.seen).length, 2);
  assert.equal(value.inputs[2].delivery_validity, "request_bound");
  assert.equal(value.results[1].current_execution_status, "completed");
  assert.equal(value.results[1].needs_reconciliation, true);
});

test("missing and conflicting data remain unavailable, never a fabricated empty success", () => {
  assert.deepEqual(continuityState(undefined, continuityIdentity), {phase: "unavailable", reason: "not_supplied"});
  for (const value of [null, {}, {...continuityFixture(), head: "b".repeat(64)}, {...continuityFixture(), human_session_id: "another-owner"},
    {...continuityFixture(), schema: "onesesh-continuity/2"}, {...continuityFixture(), read_only: false}]) {
    assert.throws(() => parse(value));
    if (value !== null) assert.deepEqual(continuityState(value, continuityIdentity), {phase: "unavailable", reason: "invalid_or_conflicting"});
  }
});

test("unknown private fields are not copied into any presentation DTO", () => {
  const value = continuityFixture();
  const raw = {...value, authorization: "PRIVATE_MARKER", raw_request: {text: "PRIVATE_MARKER"},
    inputs: value.inputs.map((row) => ({...row, text: "PRIVATE_MARKER", private_continuation: "PRIVATE_MARKER",
      destination: row.destination && {...row.destination, credentials: "PRIVATE_MARKER"},
      binding: row.binding && {...row.binding, body: "PRIVATE_MARKER"},
      acknowledgement: row.acknowledgement && {...row.acknowledgement, response_body: "PRIVATE_MARKER"}})),
    results: value.results.map((row) => ({...row, raw: "PRIVATE_MARKER"})),
    work: value.work.map((row) => ({...row, arguments: "PRIVATE_MARKER"}))};
  assert.equal(JSON.stringify(parse(raw)).includes("PRIVATE_MARKER"), false);
});

test("enum fields reject array coercion instead of accepting non-string DTO values", () => {
  for (const path of [["investigations", 0, "mode"], ["inputs", 0, "delivery_validity"],
    ["inputs", 0, "destination", "purpose"], ["inputs", 0, "acknowledgement", "provider_status"],
    ["work", 0, "state"]]) {
    const raw = continuityFixture();
    let target: Record<string | number, unknown> = raw;
    for (const key of path.slice(0, -1)) target = target[key] as Record<string | number, unknown>;
    const key = path.at(-1)!;
    target[key] = [target[key]];
    assert.throws(() => parse(raw));
  }
});

test("message proofs are unique and ordered by original creation, not focus or contiguous owner message ordinals", () => {
  assert.deepEqual(parse(continuityFixture()).inputs.map((row) => row.ordinal), [2, 4, 6, 8, 10]);
  for (const mutate of [
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].message_id = v.inputs[0].message_id;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].event_hash = v.inputs[0].event_hash;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].event_seq = 1;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].ordinal = 1;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].text_bytes = 65537;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].text_sha256 = "not-a-hash";},
  ]) assert.throws(() => parse(change(mutate)));
});

test("custody contradictions and mismatched ACKs cannot become verified consumption", () => {
  for (const mutate of [
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[4].delivery_validity = "verified_consumed";},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[0].admission = null;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[0].binding = null;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[0].destination = null;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[0].acknowledgement!.attempt_id = "foreign-attempt";},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[0].binding!.destination_version = 8;},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].delivery_validity = "not_admitted";},
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[1].admission!.item_id = v.inputs[0].admission!.item_id;},
  ]) assert.throws(() => parse(change(mutate)));
});

test("retained unverified legacy metadata and refusal stay distinct from verified consumption", () => {
  const legacy = change((v) => {v.inputs[1].delivery_validity = "retained_ack_unverified";});
  const row = parse(legacy).inputs[1];
  assert.equal(row.acknowledgement, null);
  assert.match(custodyLabels(row)[3], /not currently verified/);
  const refused = parse(continuityFixture()).inputs[3];
  assert.equal(refused.acknowledgement?.provider_status, "refused");
  assert.notEqual(custodyLabels(refused)[3], "Verified request consumption");
});

test("branch joins cannot be replaced by current attention or forged partial association", () => {
  const parsed = parse(continuityFixture());
  assert.equal(parsed.work[2].association, "unavailable");
  assert.equal(parsed.work[2].branch_id, null);
  for (const mutate of [
    (v: ReturnType<typeof continuityFixture>) => {v.inputs[0].branch_id = "foreign-branch";},
    (v: ReturnType<typeof continuityFixture>) => {v.work[0].branch_id = "foreign-branch";},
    (v: ReturnType<typeof continuityFixture>) => {v.work[2].branch_id = "branch-b";},
    (v: ReturnType<typeof continuityFixture>) => {v.work[0].destination_id = null;},
    (v: ReturnType<typeof continuityFixture>) => {v.results[0].branch_id = "foreign-branch";},
  ]) assert.throws(() => parse(change(mutate)));
});

test("queue custody requires exact receipt and reconciliation state without claiming scientific completion", () => {
  for (const mutate of [
    (v: ReturnType<typeof continuityFixture>) => {v.work[0].reconciliation_required = false;},
    (v: ReturnType<typeof continuityFixture>) => {v.work[0].receipt_sha256 = "b".repeat(64);},
    (v: ReturnType<typeof continuityFixture>) => {v.work[2].receipt_sha256 = null;},
    (v: ReturnType<typeof continuityFixture>) => {v.work[1].state = "completed";},
    (v: ReturnType<typeof continuityFixture>) => {v.work[1].item_id = v.work[0].item_id;},
  ]) assert.throws(() => parse(change(mutate)));
  assert.equal(workStateLabels.returned, "Operation returned");
  assert.match(workStateLabels.consumed, /return not recorded/);
});

test("actual accepted plan must be present and numeric-safe; digest alone is not a plan", () => {
  const raw = continuityFixture(), plan = raw.investigations[0].accepted_plan!;
  for (const candidate of [null, {...plan, max_reservation_nano_usd: Infinity},
    {...plan, max_reservation_nano_usd: Number.MAX_SAFE_INTEGER + 1}, {...plan, max_reservation_nano_usd: 0.1},
    {...plan, resources: ["shell"]}, {...plan, private: "not-a-plan-field"}]) {
    assert.throws(() => parse({...raw, investigations: [{...raw.investigations[0], accepted_plan: candidate}, raw.investigations[1]]}));
  }
  assert.throws(() => parse(change((v) => {v.investigations[0].plan_availability = "none";})));
  assert.throws(() => parse(change((v) => {v.investigations[1].mode = "Execution";})));
  assert.equal(parse(raw).investigations[0].accepted_plan?.objective, plan.objective);
});

test("results retain unseen and current ambiguity; read cannot assert scientific agreement", () => {
  const raw = continuityFixture();
  for (const candidate of [{...raw.results[0], scientific_agreement: "accepted"}, {...raw.results[0], ordinal: 0},
    {...raw.results[0], seen: 1}, {...raw.results[0], current_execution_status: "success-guaranteed"}])
    assert.throws(() => parse({...raw, results: [candidate, raw.results[1]]}));
  assert.throws(() => parse({...raw, results: [raw.results[0], {...raw.results[1], outcome_id: raw.results[0].outcome_id}]}));
  assert.equal(parse(raw).results[1].coordinator_accepted, true);
  assert.equal(parse(raw).results[1].needs_reconciliation, true);
});

test("bounds, empty inventories and not-supplied queue are explicit, with no truncation", () => {
  const raw = continuityFixture();
  const empty = parse({...raw, inputs: [], investigations: [], results: [], work: [], unknowns: [...raw.unknowns, "queue_not_supplied"]});
  assert.deepEqual(empty.inputs, []);
  for (const field of ["inputs", "investigations", "results", "work"] as const)
    assert.throws(() => parse({...raw, [field]: Array(4097).fill(raw[field][0])}));
  assert.throws(() => parse({...raw, unknowns: [...raw.unknowns, "queue_not_supplied"]}));
  assert.throws(() => parse({...raw, unknowns: ["context_inspection"]}));
  assert.throws(() => parse({...raw, unknowns: [...raw.unknowns, "PRIVATE_ERROR"]}));
});

test("read helpers perform no fetch or automatic acknowledgement and keep exact nano-USD precision", () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => {throw new Error("No request is allowed");};
  try {
    const raw = continuityFixture(), before = JSON.stringify(raw);
    assert.deepEqual(parse(raw), parse(raw));
    assert.equal(JSON.stringify(raw), before);
    assert.equal(exactReservation(1), "$0.000000001");
    assert.equal(exactReservation(1_000_000_001), "$1.000000001");
    assert.equal(exactReservation(Number.MAX_SAFE_INTEGER), "$9007199.254740991");
    assert.equal(exactReservation(0), "$0.00");
    assert.equal(exactReservation(Number.MAX_SAFE_INTEGER + 1), "Not supplied");
  } finally {globalThis.fetch = original;}
});

test("the complete projection has a four-MiB bound even when every row separately qualifies", () => {
  const raw = continuityFixture();
  const investigations = [...raw.investigations, ...Array.from({length: 75}, (_, index) => ({...raw.investigations[0],
    branch_id: `additional-${index}`, accepted_plan: {...raw.investigations[0].accepted_plan!, objective: "x".repeat(60000)}}))];
  assert.throws(() => parse({...raw, investigations}), /Continuity does not match/);
});
