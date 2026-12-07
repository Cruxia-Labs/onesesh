import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import test from "node:test";
import {parseOlmoSetupProgress} from "./olmoSetupProgress.ts";
import {RustReadCoordinator} from "./rustApi.ts";
import {type ConversationInfo} from "./rustConversation.ts";
import {ConversationHttpError, RustConversationClient, type ConversationFetch} from "./rustConversationApi.ts";

function fixture() {
  return JSON.parse(readFileSync(new URL("../tests/olmo-setup-progress.fixture.json", import.meta.url), "utf8"));
}
function paused1416() {
  return JSON.parse(readFileSync(new URL("../tests/olmo-setup-1416.fixture.json", import.meta.url), "utf8"));
}
const info: ConversationInfo = {generation: "generated-setup", schema_version: 22, head: "a".repeat(64), sequence: 17};
const signal = () => new AbortController().signal;
const path = "/v2/provisioning/olmo/setup-progress";

test("a verified recovery preserves its unresolved original and separate financial obligation", () => {
  const raw = fixture();
  raw.setup.obligations[1].private_extra = "hidden fixture";
  raw.setup.steps[3].sandbox = "hidden fixture";
  raw.setup.obligations[0].held_nano_usd = "999999999999999999";
  const parsed = parseOlmoSetupProgress(raw, info);
  assert.equal(parsed.setup?.verifiedSteps, 4);
  assert.deepEqual(parsed.setup.steps[3], {step: "seed_assets", original: "unresolved", recovery: "observed", verifiedVia: "recovery"});
  assert.equal(parsed.setup.obligations[1].held, "5000000");
  assert.equal(parsed.setup.obligations[0].held, "999999999999999999");
  assert.ok(!JSON.stringify(parsed).includes("hidden fixture"));
});

test("missing or mismatched measurements cannot become zero, success or dispatch authority", () => {
  const empty = {...fixture(), paused: null, setup: null};
  assert.deepEqual(parseOlmoSetupProgress(empty, info), {generation: info.generation, head: info.head,
    sequence: info.sequence, paused: null, setup: null});
  const invalid = [
    (v: ReturnType<typeof fixture>) => {delete v.paused;},
    (v: ReturnType<typeof fixture>) => {v.head = "b".repeat(64);},
    (v: ReturnType<typeof fixture>) => {v.setup.steps.pop();},
    (v: ReturnType<typeof fixture>) => {v.setup.verified_steps = 5;},
    (v: ReturnType<typeof fixture>) => {v.setup.steps[3].recovery = "unresolved";},
    (v: ReturnType<typeof fixture>) => {v.setup.obligations[1].held_nano_usd = 5000000;},
    (v: ReturnType<typeof fixture>) => {v.setup.obligations[1].settled_nano_usd = null;},
    (v: ReturnType<typeof fixture>) => {v.setup.obligations[0] = v.setup.obligations[1];},
    (v: ReturnType<typeof fixture>) => {v.setup.steps[0].recovery = "observed";},
    (v: ReturnType<typeof fixture>) => {v.setup.steps[4].recovery = "consumed";},
  ];
  for (const mutate of invalid) {const raw = fixture(); mutate(raw); assert.throws(() => parseOlmoSetupProgress(raw, info));}
});

test("all setup steps can be verified while the original CPU attempt still has a financial hold", () => {
  const raw = fixture();
  raw.setup.steps[4].recovery = "observed";
  raw.setup.steps[4].verified_via = "recovery";
  raw.setup.steps[5].original = "observed";
  raw.setup.steps[5].verified_via = "original";
  raw.setup.verified_steps = 6;
  raw.setup.obligations.push({...raw.setup.obligations[1], role: "prepare_recovery",
    status: "completed", needs_reconciliation: false, held_nano_usd: "0", settled_nano_usd: "1000000"});
  const snapshot = parseOlmoSetupProgress(raw, info);
  assert.equal(snapshot.setup?.verifiedSteps, 6);
  assert.equal(snapshot.setup.obligations[1].held, "5000000");
  assert.equal(snapshot.setup.obligations[3].settled, "1000000");
  assert.equal("gpu" in snapshot, false);
});

test("the paused hosted snapshot retains all eight obligations and does not credit a failed corrected prepare", () => {
  const raw = paused1416();
  const parsed = parseOlmoSetupProgress(raw, {...info, generation: raw.generation, head: raw.head, sequence: 1416});
  assert.equal(parsed.paused, true);
  assert.equal(parsed.setup?.verifiedSteps, 4);
  assert.equal(parsed.setup.totalSteps, 6);
  assert.equal(parsed.setup.obligations.length, 8);
  assert.deepEqual(parsed.setup.steps.slice(4).map(x => x.verifiedVia), [null, null]);
  const corrected = parsed.setup.obligations.find(x => x.role === "corrected_prepare");
  assert.deepEqual(corrected, {role: "corrected_prepare", status: "failed", held: "5000000", settled: "0", needsReconciliation: false});
  assert.equal(parsed.setup.obligations.filter(x => x.role === "corrected_verify").length, 0);
});

test("a successful corrected observation can verify only its own worker step and preserves all original attempts", () => {
  const raw = paused1416();
  const authority = {...info, generation: raw.generation, head: raw.head, sequence: raw.sequence};
  const prepare = raw.setup.obligations.find((row: {role: string}) => row.role === "corrected_prepare");
  raw.setup.steps[4].verified_via = "corrected_workspace";
  raw.setup.verified_steps = 5;
  assert.throws(() => parseOlmoSetupProgress(raw, authority)); // The retained failed attempt remains unverified.
  prepare.status = "completed";
  let parsed = parseOlmoSetupProgress(raw, authority);
  assert.deepEqual(parsed.setup?.steps[4], {step: "prepare", original: "unresolved", recovery: "unresolved", verifiedVia: "corrected_workspace"});
  assert.equal(parsed.setup?.steps[5].verifiedVia, null);
  raw.setup.steps[5].verified_via = "corrected_workspace";
  raw.setup.verified_steps = 6;
  assert.throws(() => parseOlmoSetupProgress(raw, authority)); // No corrected verifier observation.
  raw.setup.obligations.push({...prepare, role: "corrected_verify"});
  parsed = parseOlmoSetupProgress(raw, authority);
  assert.equal(parsed.setup?.verifiedSteps, 6);
  assert.equal(parsed.setup?.steps[5].original, "not_started");
  assert.equal(parsed.setup?.steps[5].verifiedVia, "corrected_workspace");
  raw.setup.steps[3].verified_via = "corrected_workspace";
  assert.throws(() => parseOlmoSetupProgress(raw, authority));
});

test("unexpected and repeated extended obligations still fail closed", () => {
  for (const role of ["gpu_training", "corrected_scratch", "corrected_prepare"]) {
    const raw = paused1416();
    raw.setup.obligations.push({...raw.setup.obligations[0], role});
    assert.throws(() => parseOlmoSetupProgress(raw, {...info, generation: raw.generation, head: raw.head, sequence: raw.sequence}));
  }
});

test("generated public workspace snapshots preserve failed attempts, held costs and role-specific verification", () => {
  const raw = paused1416();
  raw.generation = "generated-public-workspace";
  raw.head = "c".repeat(64);
  raw.sequence = 1418;
  const read = () => parseOlmoSetupProgress(raw, {...info, generation: raw.generation, head: raw.head,
    sequence: raw.sequence}).setup!;
  const historical = read();
  assert.equal(historical.verifiedSteps, 4);

  // The Rust setup projection includes the paired diagnostic when the public workspace roles appear.
  const prepare = {role: "public_workspace_prepare", status: "uncertain", needs_reconciliation: true,
    held_nano_usd: "5000000", settled_nano_usd: "0"};
  const diagnostic = {...prepare, role: "paired_volume", status: "completed", needs_reconciliation: false,
    held_nano_usd: "200000000"};
  raw.setup.obligations.push(prepare, diagnostic);
  raw.sequence++;
  assert.equal(read().verifiedSteps, 4);
  raw.setup.steps[4].verified_via = "public_workspace";
  raw.setup.verified_steps = 5;
  assert.throws(read); // A completed diagnostic cannot verify preparation.
  prepare.status = "completed";
  prepare.needs_reconciliation = false;
  raw.sequence++;
  const prepared = read();
  assert.equal(prepared.verifiedSteps, 5);
  assert.deepEqual(prepared.steps[4], {...historical.steps[4], verifiedVia: "public_workspace"});
  assert.deepEqual(prepared.steps[5], historical.steps[5]);

  const verify = {...prepare, role: "public_workspace_verify", status: "failed"};
  raw.setup.obligations.splice(-1, 0, verify);
  raw.setup.steps[5].verified_via = "public_workspace";
  raw.setup.verified_steps = 6;
  assert.throws(read);
  verify.status = "completed";
  raw.sequence += 2;
  const complete = read();
  assert.equal(complete.verifiedSteps, 6);
  assert.deepEqual(complete.steps[5], {...historical.steps[5], verifiedVia: "public_workspace"});
  assert.deepEqual(complete.obligations.slice(0, historical.obligations.length), historical.obligations);
  assert.deepEqual(complete.obligations.slice(-3).map(o => [o.role, o.held, o.settled]), [
    ["public_workspace_prepare", "5000000", "0"], ["public_workspace_verify", "5000000", "0"],
    ["paired_volume", "200000000", "0"],
  ]);
  raw.setup.steps[3].verified_via = "public_workspace";
  assert.throws(read);
});

test("a marker inspection retains its cost hold without advancing the six setup steps", () => {
  const raw = paused1416();
  const snapshot = {...info, generation: raw.generation, head: raw.head, sequence: raw.sequence};
  const marker = {role: "marker_metadata", status: "uncertain", needs_reconciliation: true,
    held_nano_usd: "5000000", settled_nano_usd: "0"};
  raw.setup.obligations.push(marker);
  for (const status of ["uncertain", "failed", "completed"]) {
    marker.status = status;
    const setup = parseOlmoSetupProgress(raw, snapshot).setup!;
    assert.deepEqual([setup.verifiedSteps, setup.totalSteps], [4, 6]);
    assert.deepEqual(setup.obligations.at(-1), {role: "marker_metadata", status,
      needsReconciliation: true, held: "5000000", settled: "0"});
  }
  raw.setup.verified_steps = 5;
  assert.throws(() => parseOlmoSetupProgress(raw, snapshot));
});

test("normal client makes three authenticated GETs and distinguishes absent feature, absent record and denied access", async () => {
  for (const scenario of ["observed", "no-record", "no-route", "denied", "disconnected", "changed-head", "changed-generation", "payload-head"]) {
    const paths: string[] = [];
    const transport: ConversationFetch = async (url, init) => {
      paths.push(url);
      assert.equal(init.method, "GET"); assert.equal(init.body, undefined);
      assert.equal(new Headers(init.headers).get("Authorization"), "Bearer fixture");
      assert.equal(init.credentials, "omit"); assert.equal(init.cache, "no-store"); assert.equal(init.redirect, "error");
      if (url === "/v2/info") {
        if (paths.length === 3 && scenario === "changed-head") return Response.json({...info, sequence: 18, head: "b".repeat(64)});
        if (paths.length === 3 && scenario === "changed-generation") return Response.json({...info, generation: "successor"});
        return Response.json(info);
      }
      assert.equal(url, path);
      if (scenario === "denied") return Response.json({error: "unauthorized"}, {status: 403});
      if (scenario === "no-route") return Response.json({error: "not_found"}, {status: 404});
      if (scenario === "disconnected") throw new TypeError("fixture network loss");
      const raw = fixture();
      if (scenario === "no-record") raw.setup = null;
      if (scenario === "payload-head") raw.head = "b".repeat(64);
      return Response.json(raw);
    };
    const request = new RustConversationClient("fixture", transport).readOlmoSetupProgress({...info, sequence: 15}, signal());
    if (scenario === "no-route") assert.equal(await request, null);
    else if (scenario === "no-record") assert.equal((await request)?.setup, null);
    else if (scenario === "observed") assert.equal((await request)?.setup?.verifiedSteps, 4);
    else if (scenario === "denied") await assert.rejects(request, (e: unknown) => e instanceof ConversationHttpError && e.status === 403);
    else await assert.rejects(request);
    const interrupted = ["denied", "disconnected", "payload-head"].includes(scenario);
    assert.deepEqual(paths, interrupted ? ["/v2/info", path] : ["/v2/info", path, "/v2/info"]);
  }
});

test("disconnect invalidates an in-flight setup read even when its transport ignores cancellation", async () => {
  const coordinator = new RustReadCoordinator();
  const reached = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
  const client = new RustConversationClient("fixture", async url => {
    if (url === "/v2/info") return Response.json(info);
    reached.resolve(); await release.promise; return Response.json(fixture());
  });
  const request = coordinator.run(signal => client.readOlmoSetupProgress(info, signal));
  await reached.promise; coordinator.cancel(); release.resolve();
  assert.deepEqual(await request, {current: false});
});

test("bound release keeps both earlier attempts and requires completion by the same release", () => {
  const raw = paused1416();
  const snapshot = {...info, generation: raw.generation, head: raw.head, sequence: raw.sequence};
  const read = () => parseOlmoSetupProgress(raw, snapshot).setup!;
  const earlier = read().obligations;
  const sha = "7".repeat(64);
  const prepare = {role: "bound_workspace_prepare", status: "uncertain", needs_reconciliation: true,
    held_nano_usd: "5000000", settled_nano_usd: "0", release_sha256: sha};
  raw.setup.obligations.push(prepare);
  assert.equal(read().verifiedSteps, 4);
  raw.setup.steps[4].verified_via = "bound_workspace";
  raw.setup.verified_steps = 5;
  assert.throws(read);
  prepare.status = "completed";
  assert.equal(read().verifiedSteps, 5);
  const verify = {...prepare, role: "bound_workspace_verify", release_sha256: "8".repeat(64)};
  raw.setup.obligations.push(verify);
  raw.setup.steps[5].verified_via = "bound_workspace";
  raw.setup.verified_steps = 6;
  assert.throws(read);
  verify.release_sha256 = sha;
  const done = read();
  assert.equal(done.verifiedSteps, 6);
  assert.equal(done.obligations.at(-1)?.releaseSha256, sha);
  assert.deepEqual(done.obligations.slice(0, earlier.length), earlier);
});
