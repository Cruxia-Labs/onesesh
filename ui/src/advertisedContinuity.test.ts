import assert from "node:assert/strict";
import test from "node:test";
import {readFile} from "node:fs/promises";
import {advertisedOwnerContinuity} from "./advertisedContinuity.ts";
import {conversationProjection} from "./oneseshProjection.ts";
import {parseSnapshot} from "./model.ts";
import {ReadCoordinator} from "./api.ts";
import {advertisedContinuityFixture} from "../tests/continuity158.fixture.ts";

const unavailable = {phase: "unavailable", reason: "not_supplied"};
const refused = {phase: "unavailable", reason: "invalid_or_conflicting"};
const read = (raw: unknown) => advertisedOwnerContinuity(raw, conversationProjection(raw));

test("v2 advertised projection retains outside-roster custody and rejects schema mismatches", () => {
  const raw:any = advertisedContinuityFixture();
  raw.supported_read_models.human_continuity="onesesh-continuity/2";
  raw.human_continuity.schema="onesesh-continuity/2";
  for (const input of raw.human_continuity.inputs) if (input.destination)
    input.destination.assembly_membership="current";
  const outside=raw.human_continuity.inputs[0].destination.session_id;
  for (const input of raw.human_continuity.inputs) if (input.destination?.session_id===outside) {
    input.destination.purpose=null;
    input.destination.assembly_membership="outside_current_assembly";
  }
  const result=read(raw);
  assert.equal(result.phase,"ready");
  if (result.phase==="ready") assert.deepEqual(result.value,raw.human_continuity);
  raw.supported_read_models.human_continuity="onesesh-continuity/1";
  assert.deepEqual(read(raw),refused);
});

test("advertised156 snapshot reaches147 only with exact owner, revision and original identity joins", () => {
  const raw = advertisedContinuityFixture(), before = JSON.stringify(raw);
  const value = read(parseSnapshot(raw));
  assert.equal(value.phase, "ready");
  if (value.phase === "ready") {
    assert.deepEqual(value.value, raw.human_continuity);
    assert.equal(value.value.results.filter((row) => !row.seen).length, 2);
  }
  assert.equal(JSON.stringify(raw), before);
});

test("absent support is unavailable even with an unsolicited projection; no inference from commands", () => {
  const raw = advertisedContinuityFixture();
  const {supported_read_models: _support, ...legacy} = raw;
  assert.deepEqual(read(legacy), unavailable);
  assert.deepEqual(read({...legacy, supported_owner_commands: ["human_continuity", "lab_enqueue"]}), unavailable);
  assert.deepEqual(advertisedOwnerContinuity(null, null), unavailable);
});

test("malformed advertised capability or missing projection refuses instead of fabricated success", () => {
  const raw = advertisedContinuityFixture();
  for (const support of [null, [], {}, "onesesh-continuity/1", {...raw.supported_read_models, schema: "v2"},
    {...raw.supported_read_models, human_continuity: ["onesesh-continuity/1"]},
    {...raw.supported_read_models, dispatch: true}])
    assert.deepEqual(read({...raw, supported_read_models: support}), refused);
  for (const human_continuity of [undefined, null, {}, {...raw.human_continuity, head: "b".repeat(64)},
    {...raw.human_continuity, human_session_id: "foreign"}])
    assert.deepEqual(read({...raw, human_continuity}), refused);
});

test("base, conversation, source and reply owner/revision are joined without stale observation reuse", () => {
  const raw = advertisedContinuityFixture(), conversation = conversationProjection(raw)!;
  for (const patch of [{head: "b".repeat(64)}, {configured_human_session_id: "foreign"}, {read_only: false},
    {human_session: {...raw.human_session, head: "b".repeat(64)}},
    {human_replies: {...raw.human_replies, human_session_id: "foreign"}},
    {human_replies: {...raw.human_replies, head: "b".repeat(64)}}])
    assert.deepEqual(advertisedOwnerContinuity({...raw, ...patch}, conversation), refused);
  assert.deepEqual(advertisedOwnerContinuity(raw, null), refused);
});

test("message map must be complete and match owner identity, bytes and exact original event proofs", () => {
  for (const mutate of [
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs.pop();},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].message_id = "other";},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].ordinal = 1;},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].branch_id = "branch-b";},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].text_bytes++;},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].text_sha256 = "f".repeat(64);},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].event_seq++;},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_continuity.inputs[0].event_hash = "f".repeat(64);},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_replies.human_message_events.pop();},
    (raw: ReturnType<typeof advertisedContinuityFixture>) => {raw.human_replies.human_message_events[1] = raw.human_replies.human_message_events[0];},
  ]) {const raw = advertisedContinuityFixture(); mutate(raw); assert.deepEqual(read(raw), refused);}
});

test("owner-associated modes, versions and plan identities must agree; lab-wide branches are not invented ownership", () => {
  for (const patch of [{mode: "Planning"}, {mode_version: 5}, {plan_digest: "f".repeat(64)}]) {
    const raw = advertisedContinuityFixture();
    Object.assign(raw.human_continuity.investigations[0], patch);
    assert.deepEqual(read(raw), refused);
  }
  const raw = advertisedContinuityFixture();
  raw.branches.push({id: "unowned-branch", title: "Other lab work"});
  raw.investigation_modes.push({schema_version: 1, branch_id: "unowned-branch", mode: "Exploration", version: 0, plan_digest: null});
  assert.equal(read(raw).phase, "ready");
  raw.human_continuity.investigations.push({...raw.human_continuity.investigations[1], branch_id: "unowned-branch"});
  assert.deepEqual(read(raw), refused);
});

test("result identity, unread and uncertainty must agree across both read projections", () => {
  for (const patch of [{outcome_id: "other"}, {execution_id: "other"}, {branch_id: "branch-b"}, {seen: true},
    {observed_status: "refused"}, {current_execution_status: "running"}, {needs_reconciliation: true}, {coordinator_accepted: false}]) {
    const raw = advertisedContinuityFixture();
    Object.assign(raw.human_continuity.results[0], patch);
    assert.deepEqual(read(raw), refused);
  }
  const raw = advertisedContinuityFixture();
  raw.human_continuity.results.pop();
  assert.deepEqual(read(raw), refused);
  assert.deepEqual(advertisedOwnerContinuity(advertisedContinuityFixture(), {...conversationProjection(advertisedContinuityFixture())!, results: null}), refused);
});

test("adapter has no requests, state mutation or automatic acknowledgement and strips unknown private fields", () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => {throw new Error("No fetch permitted");};
  try {
    const raw = advertisedContinuityFixture(), before = JSON.stringify(raw);
    const result = read({...raw, authorization: "PRIVATE_MARKER", human_continuity: {...raw.human_continuity,
      private_continuation: "PRIVATE_MARKER", work: raw.human_continuity.work.map((row) => ({...row, arguments: "PRIVATE_MARKER"}))}});
    assert.equal(result.phase, "ready");
    assert.equal(JSON.stringify(result).includes("PRIVATE_MARKER"), false);
    assert.equal(JSON.stringify(raw), before);
    assert.deepEqual(read(raw), read(raw));
  } finally {globalThis.fetch = original;}
});

test("existing coordinator fences late refresh and disconnect; no adapter response can bypass the snapshot gate", async () => {
  const coordinator = new ReadCoordinator(), first = advertisedContinuityFixture();
  let release!: (value: typeof first) => void;
  const oldRead = coordinator.run(() => new Promise<typeof first>((resolve) => {release = resolve;}));
  const current = await coordinator.run(async () => first);
  release(first);
  assert.equal((await oldRead).current, false);
  assert.equal(current.current && read(current.value).phase, "ready");
  const disconnected = coordinator.run(() => new Promise<typeof first>((resolve) => {release = resolve;}));
  coordinator.cancel(); release(first);
  assert.equal((await disconnected).current, false);
});

test("App integration is a memoized read beside OneSeshView, without new command or effect plumbing", async () => {
  const source = await readFile(new URL("./App.tsx", import.meta.url), "utf8");
  assert.match(source, /useMemo\(\(\) => advertisedOwnerContinuity\(model\?\.snapshot, conversation\), \[model, conversation\]\)/);
  assert.match(source, /<OwnerContinuityPanel state=\{continuity\}/);
  assert.match(source, /focusBranchId=\{conversation\.session\.focus_branch_id\}/);
  assert.ok(source.indexOf("<OwnerContinuityPanel") > source.indexOf("<OneSeshView"));
  const readAdapter = await readFile(new URL("./advertisedContinuity.ts", import.meta.url), "utf8");
  assert.doesNotMatch(readAdapter, /\bfetch\s*\(|\buseEffect\s*\(|\bsetInterval\s*\(|\blocalStorage\b/);
});
