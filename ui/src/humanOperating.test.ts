import assert from "node:assert/strict";
import test from "node:test";
import { CommandLedger, prepareCommand, validReceipt, validateHumanPlan } from "./commands.ts";
import { planFromDraft, emptyHumanPlan } from "./humanPlan.ts";
import { humanCommandSupported } from "./ownerCommandSupport.ts";
import { parseSnapshot } from "./model.ts";
import { DurableCommands } from "./durableCommands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";

const head = "a".repeat(64), next = "b".repeat(64), coordinator = "c".repeat(64), session = "owner";
const plan = {objective: "Compare the development outcomes", allowed_spec_ids: ["spec_one"], resources: ["cpu"], max_reservation_nano_usd: 1};
const providerTurns = {session_id: "investigator", scope_sha256: head, route_name: "declared-route", policy_id: "declared-policy",
  policy_sha256: head, consumer_release_id: "consumer", consumer_release_sha256: head,
  composition_release_id: "composition", composition_release_sha256: head, max_output_tokens: 32768, max_turns: 3,
  max_total_reservation_nano_usd: 30_000_000_000};
const commands = [
  prepareCommand("human_accept_plan", {branch_id: "branch", expected_version: 4, plan}, head, "accept-plan"),
  prepareCommand("human_mode", {branch_id: "branch", expected_version: 4, mode: "Execution"}, head, "set-mode"),
  prepareCommand("human_result_seen", {outcome_id: "outcome"}, head, "seen"),
];
const acknowledgements = [
  {schema_version: 1, branch_id: "branch", version: 5, mode: "Planning", plan_digest: head, head: next},
  {schema_version: 1, branch_id: "branch", version: 5, mode: "Execution", plan_digest: head, head: next},
  {session_id: session, outcome_id: "outcome", seen: true, unchanged: false, scientific_agreement: "not_asserted", head: next},
];

test("new owner operating controls require explicit advertised support, never legacy fallback", () => {
  const snapshot = {schema_version: 1, head, read_only: true, paused: false, questions: [], branches: [], models: [], runs: [], records: [], budget: {}};
  for (const command of commands) {
    assert.equal(humanCommandSupported(parseSnapshot(snapshot), command.type), false);
    assert.equal(humanCommandSupported(parseSnapshot({...snapshot, supported_owner_commands: []}), command.type), false);
    assert.equal(humanCommandSupported(parseSnapshot({...snapshot, supported_owner_commands: [command.type]}), command.type), true);
  }
});

test("closed plan schemas preserve exact numeric bounds and do not manufacture provider scope", () => {
  assert.deepEqual(planFromDraft({objective: plan.objective, specificationIds: "spec_one", resources: ["cpu"],
    reservationUsd: "0.000000001", providerTurns: ""}), plan);
  const version2 = {...plan, schema_version: 2, allowed_spec_ids: [], resources: ["investigator"], provider_turns: providerTurns};
  assert.doesNotThrow(() => validateHumanPlan(version2));
  const prepared = prepareCommand("human_accept_plan", {branch_id: "branch", expected_version: 0, plan: version2}, head);
  assert.deepEqual(prepared.payload.plan, version2);
  assert.equal(Object.isFrozen(prepared.payload.plan), true);
  assert.throws(() => planFromDraft(emptyHumanPlan()));
  for (const invalid of [
    {...plan, extra: true}, {...plan, allowed_spec_ids: []}, {...plan, allowed_spec_ids: ["same", "same"]},
    {...plan, resources: ["shell"]}, {...plan, resources: ["cpu", "cpu"]}, {...plan, max_reservation_nano_usd: -1},
    {...plan, max_reservation_nano_usd: Number.MAX_SAFE_INTEGER + 1}, {...plan, max_reservation_nano_usd: Infinity},
    {...plan, max_reservation_nano_usd: 0.1}, {...plan, objective: "\uD800"}, {...plan, objective: "界".repeat(22000)},
    {...version2, provider_turns: {...providerTurns, arbitrary_authority: true}},
    {...version2, provider_turns: {...providerTurns, max_turns: 1025}},
    {...version2, provider_turns: {...providerTurns, policy_sha256: "not-a-pin"}},
  ]) assert.throws(() => validateHumanPlan(invalid));
  for (const reservationUsd of ["1e3", "0.0000000001", "9007199.254740992", "Infinity"])
    assert.throws(() => planFromDraft({objective: plan.objective, specificationIds: "spec_one", resources: ["cpu"], reservationUsd, providerTurns: ""}));
  assert.throws(() => planFromDraft({...emptyHumanPlan(), objective: "Typed", resources: ["investigator"], reservationUsd: "1",
    providerTurns: JSON.stringify(providerTurns).replace('"max_turns":3', '"max_turns":9007199254740993')}), /cannot preserve/);
});

test("human payloads are closed and do not confuse investigation versions with inbox acknowledgement", () => {
  for (const [type, payload] of [
    ["human_accept_plan", {branch_id: "branch", expected_version: 0, plan, dispatch: true}],
    ["human_accept_plan", {branch_id: null, expected_version: 0, plan}],
    ["human_mode", {branch_id: "branch", expected_version: true, mode: "Planning"}],
    ["human_mode", {branch_id: "branch", expected_version: 0, mode: "execution"}],
    ["human_result_seen", {outcome_id: "outcome", expected_version: 0}],
    ["human_result_seen", {outcome_id: "outcome", scientific_agreement: true}],
  ] as const) assert.throws(() => prepareCommand(type, payload, head));
});

test("plan and mode acknowledgements require exact branch, mode, increment and plan identity shape", () => {
  for (const i of [0, 1]) {
    const command = commands[i], ack = acknowledgements[i];
    assert.equal(validReceipt(command, ack, session), true);
    for (const change of [{branch_id: "other"}, {mode: "Exploration"}, {version: 4}, {version: Number.MAX_SAFE_INTEGER + 1},
      {plan_digest: null}, {schema_version: 2}, {plan_digest: "unknown"}])
      assert.equal(validReceipt(command, {...ack, ...change}, session), false);
  }
  const exploration = prepareCommand("human_mode", {branch_id: "branch", expected_version: 4, mode: "Exploration"}, head);
  assert.equal(validReceipt(exploration, {...acknowledgements[1], mode: "Exploration", plan_digest: null}, session), true);
});

test("seen acknowledgement needs the original session/outcome and never asserts agreement", () => {
  const ack = acknowledgements[2];
  assert.equal(validReceipt(commands[2], ack, session), true);
  for (const change of [{session_id: "other"}, {outcome_id: "other"}, {seen: false}, {unchanged: "yes"}, {scientific_agreement: "accepted"}])
    assert.equal(validReceipt(commands[2], {...ack, ...change}, session), false);
  assert.equal(validReceipt(commands[2], ack), false);
});

for (const [index, command] of commands.entries()) {
  test(`${command.type}: retain before one send; lost receipt reload uses only original-envelope query`, async () => {
    const items = new Map<string, string>();
    const storage = {getItem: (key: string) => items.get(key) ?? null, setItem: (key: string, value: string) => {items.set(key, value);}, removeItem: (key: string) => {items.delete(key);}};
    const store = new PendingCommandStore(storage, coordinator), ledger = new CommandLedger();
    ledger.state = {phase: "review", command};
    const exclusive = async <T,>(_name: string, action: () => Promise<T>) => action();
    const flow = new DurableCommands(ledger, store, exclusive); flow.humanSessionId = session;
    const original = globalThis.fetch; let sends = 0;
    globalThis.fetch = async (path, init) => {
      assert.deepEqual(JSON.parse(String(init?.body)), command);
      assert.deepEqual(store.read()?.command, command);
      if (path === "/api/commands") { sends++; return Response.json(acknowledgements[index]); }
      throw new Error("lost receipt query");
    };
    try {
      await assert.rejects(flow.send("SYNTHETIC_TOKEN", head));
      assert.equal(JSON.stringify([...items.values()]).includes("SYNTHETIC_TOKEN"), false);
      const reload = new DurableCommands(new CommandLedger(), store, exclusive); reload.humanSessionId = session;
      assert.equal(reload.restore().phase, "uncertain");
      assert.equal((await reload.send("SYNTHETIC_TOKEN", head)).phase, "uncertain");
      assert.equal(sends, 1);
      globalThis.fetch = async (path, init) => {
        assert.equal(path, "/api/command-receipts"); assert.deepEqual(JSON.parse(String(init?.body)), command);
        return Response.json({coordinator_id: coordinator, command_id: command.command_id, status: "committed", read_only: true,
          resend_authorized: false, committed_head: next, request_hash: "d".repeat(64)});
      };
      assert.equal((await reload.reconcile("SYNTHETIC_TOKEN")).phase, "committed");
      assert.equal(store.read(), null);
    } finally {globalThis.fetch = original;}
  });
}
