/** Seven first synthetic-fetch/client-storage methods, UNRUN by author.
 * No browser, server, genuine receipt, model or provider is qualified here.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { PendingCommandStore } from "./pendingCommand.ts";
import { COMMAND, RECEIPT, ScientificRevisionClient2104, revisionSupport, sha, validRevisionReceipt,
  type Exclusive, type PendingRevision, type RevisionSupport } from "./scientificRevision2104.ts";

const H = "a".repeat(64), C = "c".repeat(64), R = "d".repeat(64), A = "f".repeat(64);
const args = {session_id: "scientist2093", expected_version: 7, interpretation_record_id: "interpretation2093",
  revises: "prior2093", dependencies: [], grant_ids: ["grant2093"], require_complete_outputs: true};
const support: RevisionSupport = {coordinator_id: C, human_session_id: "owner", head: H,
  configuration_sha256: A, release_id: "revision2093", release_sha256: R};
const DIRECTOR = "synthetic2093-DIRECTOR-not-for-storage", BEARER = "synthetic2093-BEARER-not-for-storage";
function setup() {
  const values = new Map<string, string>(), writes: string[] = [];
  const storage = {getItem: (k: string) => values.get(k) ?? null,
    setItem: (k: string, v: string) => { values.set(k, v); writes.push(v); }, removeItem: (k: string) => { values.delete(k); }};
  let tail: Promise<unknown> = Promise.resolve();
  const exclusive: Exclusive = (_name, action) => {
    const next = tail.then(action); tail = next.catch(() => undefined); return next;
  };
  const client = new ScientificRevisionClient2104(storage, support, exclusive);
  return {values, writes, storage, exclusive, client, pending: client.prepare(args, "command2093")};
}
async function receipt(p: PendingRevision, status = "committed") {
  const committed = status === "committed", original = "b".repeat(64);
  return {schema: RECEIPT, coordinator_id: p.coordinator, human_session_id: p.human_session_id,
    command_id: p.command.command_id, command_type: COMMAND, arguments_sha256: await sha(p.command.payload.arguments),
    request_identity_sha256: await sha({schema: "scientific-revision-request/1", arguments: p.command.payload.arguments,
      configuration_sha256: p.configuration_sha256, release_id: p.release_id, release_sha256: p.release_sha256}),
    release_id: p.release_id, release_sha256: p.release_sha256, configuration_sha256: p.configuration_sha256,
    status, request_hash: committed ? "e".repeat(64) : null, committed_head: committed ? original : null,
    observed_head: "9".repeat(64), result: committed ? {head: original, record_id: "record_" + "f".repeat(32), reassessment_ids: [],
      source_interpretation_record_id: p.command.payload.arguments.interpretation_record_id,
      authorship: "coordinator_linked_revision_of_owned_investigator_interpretation",
      claim_validation: "provisional_interpretation_not_independently_verified", dispatch_authorized: false, automatic_retry: false} : null,
    historical_receipt: true, current_scientific_usability: null, read_only: true, resend_authorized: false};
}

test("2104 first lost response retains only credential-free intent and reload is receipt-only", async () => {
  const s = setup(), originalFetch = globalThis.fetch, paths: string[] = [];
  globalThis.fetch = async (path, init) => {
    paths.push(String(path));
    assert.ok(s.client.pending());
    assert.equal(JSON.parse(String(init?.body)).payload.director_token, DIRECTOR);
    assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer " + BEARER);
    throw new Error("Synthetic lost response after potential remote commit");
  };
  try {
    await assert.rejects(s.client.send(s.pending, H, BEARER, DIRECTOR));
    assert.equal(paths.length, 1);
    for (const write of s.writes) { assert.ok(!write.includes(DIRECTOR)); assert.ok(!write.includes(BEARER)); assert.ok(!write.includes("director_token")); }
    const reloaded = new ScientificRevisionClient2104(s.storage, support, s.exclusive);
    assert.deepEqual(reloaded.pending(), s.pending);
    await assert.rejects(reloaded.send(s.pending, H, BEARER, DIRECTOR));
    assert.equal(paths.length, 1);
    const committed = await receipt(s.pending);
    globalThis.fetch = async path => { paths.push(String(path)); return Response.json(committed); };
    assert.equal((await reloaded.reconcile(BEARER, DIRECTOR)).status, "committed");
    assert.deepEqual(paths, ["/api/commands", "/api/command-receipts"]);
    assert.equal(reloaded.pending(), null);
    assert.equal(s.storage.getItem(s.client.key), null);
    // Another live client cannot infer its outcome from a different client's
    // cleared storage. Keep its latch until its OWN exact receipt observation.
    assert.deepEqual(s.client.pending(), s.pending);
    await assert.rejects(s.client.send(s.pending, H, BEARER, DIRECTOR));
    assert.deepEqual(paths, ["/api/commands", "/api/command-receipts"]);
    globalThis.fetch = async path => {
      paths.push(String(path)); assert.ok(s.storage.getItem(s.client.key));
      return Response.json(committed);
    };
    await s.client.reconcile(BEARER, DIRECTOR);
    assert.deepEqual(paths, ["/api/commands", "/api/command-receipts", "/api/command-receipts"]);
    assert.equal(s.client.pending(), null);
    assert.equal(s.storage.getItem(s.client.key), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("2104 first missing or conflicting receipt stays durable with no resend", async () => {
  const s = setup(), originalFetch = globalThis.fetch;
  s.storage.setItem(s.client.key, JSON.stringify(s.pending));
  try {
    const missing = await receipt(s.pending, "not_observed");
    globalThis.fetch = async path => { assert.equal(path, "/api/command-receipts"); return Response.json(missing); };
    assert.equal((await s.client.reconcile(BEARER, DIRECTOR)).status, "not_observed");
    assert.ok(s.client.pending());
    const good = await receipt(s.pending);
    for (const change of [{coordinator_id: H}, {human_session_id: "foreign"}, {resend_authorized: true},
      {arguments_sha256: H}, {request_identity_sha256: H}, {committed_head: H}, {current_scientific_usability: true}]) {
      globalThis.fetch = async () => Response.json({...good, ...change});
      await assert.rejects(s.client.reconcile(BEARER, DIRECTOR));
      assert.ok(s.client.pending());
    }
    // Current observation need not equal the original commit: no false equality.
    globalThis.fetch = async () => Response.json(good);
    assert.notEqual(good.observed_head, good.committed_head);
    await s.client.reconcile(BEARER, DIRECTOR);
    assert.equal(s.client.pending(), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("2104 first shared inbox refuses ordinary commands and serializes competing revision sends", async () => {
  const s = setup(), originalFetch = globalThis.fetch;
  const ordinary = new PendingCommandStore(s.storage, C);
  const command = {command_id: "ordinary2093", expected_head: H, type: "create_question" as const, payload: {text: "Generated"}};
  ordinary.stage(command);
  let sends = 0;
  globalThis.fetch = async () => { sends++; throw new Error("Synthetic loss"); };
  try {
    await assert.rejects(s.client.send(s.pending, H, BEARER, DIRECTOR));
    assert.equal(sends, 0); assert.equal(ordinary.read()?.command.command_id, command.command_id);
    // Remove ONLY this generated test fixture directly, not a production recovery action.
    s.values.delete(s.client.key);
    const second = new ScientificRevisionClient2104(s.storage, support, s.exclusive);
    const results = await Promise.allSettled([s.client.send(s.pending, H, BEARER, DIRECTOR),
      second.send(second.prepare(args, "competing2093"), H, BEARER, DIRECTOR)]);
    assert.equal(results.filter(r => r.status === "rejected").length, 2);
    assert.equal(sends, 1);
    assert.equal(s.client.pending()?.command.command_id, "command2093");
    assert.throws(() => ordinary.read()); // Old App refuses unknown intent, never overwrites it.
  } finally { globalThis.fetch = originalFetch; }
});

test("2104 first exact advertised capability and nested secret rejection precede storage or transport", async () => {
  const s = setup(), originalFetch = globalThis.fetch;
  const snapshot = {read_only: true, coordinator_id: C, configured_human_session_id: "owner", head: H,
    supported_scientific_revision: {schema: "onesesh-scientific-revision-mount/1", command: COMMAND,
      receipt_schema: RECEIPT, ...support, director_authentication_required: true,
      eligibility: "revalidated_at_publication", dispatch_authorized: false, automatic_retry: false}};
  assert.deepEqual(revisionSupport(snapshot), support);
  assert.throws(() => revisionSupport({...snapshot, head: "b".repeat(64)}));
  assert.throws(() => s.client.prepare({...args, director_token: DIRECTOR}));
  let calls = 0; globalThis.fetch = async () => { calls++; throw new Error("Must not reach transport"); };
  try {
    await assert.rejects(s.client.send(s.pending, H, BEARER, ""));
    await assert.rejects(s.client.send(s.pending, "b".repeat(64), BEARER, DIRECTOR));
    const forged = {...s.pending, command: {...s.pending.command, payload: {...s.pending.command.payload, director_token: DIRECTOR}}};
    await assert.rejects(s.client.send(forged, H, BEARER, DIRECTOR));
    assert.equal(calls, 0); assert.equal(s.writes.length, 0);
  } finally { globalThis.fetch = originalFetch; }
});

test("2104 first live uncertainty survives external storage disappearance and refresh", async () => {
  const s = setup(), originalFetch = globalThis.fetch, paths: string[] = [];
  globalThis.fetch = async path => { paths.push(String(path)); throw new Error("Synthetic response loss"); };
  try {
    await assert.rejects(s.client.send(s.pending, H, BEARER, DIRECTOR));
    s.values.delete(s.client.key); // Generated fixture of another tab clearing storage, NOT proof of absence.
    s.client.select({...support, head: "9".repeat(64)});
    assert.deepEqual(s.client.pending(), s.pending);
    assert.throws(() => s.client.prepare(args, "replacement2093"));
    await assert.rejects(s.client.send(s.pending, H, BEARER, DIRECTOR));
    assert.deepEqual(paths, ["/api/commands"]);
    const committed = await receipt(s.pending);
    globalThis.fetch = async path => {
      paths.push(String(path)); assert.ok(s.storage.getItem(s.client.key));
      return Response.json(committed);
    };
    await s.client.reconcile(BEARER, DIRECTOR);
    assert.deepEqual(paths, ["/api/commands", "/api/command-receipts"]);
    assert.equal(s.client.pending(), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("2104 first exact eight-field result rejects every missing field and unexpected extras without clearing intent", async () => {
  const s = setup(), originalFetch = globalThis.fetch;
  s.storage.setItem(s.client.key, JSON.stringify(s.pending));
  const good = await receipt(s.pending);
  assert.ok(good.result);
  const complete = {...good.result};
  try {
    const variants: Record<string, unknown>[] = [];
    for (const field of Object.keys(complete)) {
      const missing: Record<string, unknown> = {...complete}; delete missing[field]; variants.push(missing);
    }
    variants.push({...complete, invented_reassessment_count: 0}, {...complete, command_replayed: false},
      {...complete, reassessment_ids: null}, {...complete, reassessment_ids: "not-an-array"},
      {...complete, record_id: "not-a-writer-record-id"});
    for (const result of variants) {
      globalThis.fetch = async path => { assert.equal(path, "/api/command-receipts"); return Response.json({...good, result}); };
      await assert.rejects(s.client.reconcile(BEARER, DIRECTOR));
      assert.deepEqual(s.client.pending(), s.pending);
      assert.ok(s.storage.getItem(s.client.key));
    }
    globalThis.fetch = async () => Response.json(good);
    await s.client.reconcile(BEARER, DIRECTOR);
    assert.equal(s.client.pending(), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("2104 first reassessment IDs accept empty or uncapped sorted unique writer IDs and refuse malformed lists", async () => {
  const s = setup(), originalFetch = globalThis.fetch;
  const good = await receipt(s.pending);
  assert.ok(good.result);
  const record = (n: number) => "record_" + n.toString(16).padStart(32, "0");
  const candidate = (ids: unknown) => ({...good, result: {...good.result, reassessment_ids: ids}});
  assert.equal(await validRevisionReceipt(candidate([]), s.pending), true);
  assert.equal(await validRevisionReceipt(candidate([record(1), record(2)]), s.pending), true);
  for (const malformed of [null, {}, false, "none", [null], [1], ["wrong"],
      ["record_" + "A".repeat(32)], [record(2), record(1)], [record(1), record(1)], [[record(1)]]]) {
    assert.equal(await validRevisionReceipt(candidate(malformed), s.pending), false);
  }
  // This is a bounded GENERATED model of a large valid original result, not a
  // new protocol ceiling. The actual writer sets no reassessment-count cap.
  const many = Array.from({length: 5001}, (_unused, n) => record(n));
  assert.equal(await validRevisionReceipt(candidate(many), s.pending), true);
  s.storage.setItem(s.client.key, JSON.stringify(s.pending));
  globalThis.fetch = async path => { assert.equal(path, "/api/command-receipts"); return Response.json(candidate(many)); };
  try {
    await s.client.reconcile(BEARER, DIRECTOR);
    assert.equal(s.client.pending(), null);
  } finally { globalThis.fetch = originalFetch; }
});

