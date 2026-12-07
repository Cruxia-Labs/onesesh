import assert from "node:assert/strict";
import test from "node:test";
import {
  CommandLedger,
  commandsBlocked,
  parseSpecification,
  prepareCommand,
  reservationNanos,
} from "./commands.ts";

const head = "a".repeat(64);
const nextHead = "b".repeat(64);

test("review binds a frozen copy of payload, command identity and exact head", () => {
  const payload = {
    record: { branch_id: "synthetic-branch", statement: "Synthetic test" },
  };
  const command = prepareCommand("record", payload, head, "synthetic-command");
  payload.record.statement = "changed after review";
  assert.equal(
    (command.payload.record as { statement: string }).statement,
    "Synthetic test",
  );
  assert.deepEqual(Object.keys(command).sort(), [
    "command_id",
    "expected_head",
    "payload",
    "type",
  ]);
  assert.equal(command.command_id, "synthetic-command");
  assert.equal(command.expected_head, head);
  assert.throws(() => prepareCommand("pause", { paused: true }, "invalid"));
  assert.throws(() => prepareCommand("fork_branch" as never, {}, head));
  assert.throws(() => prepareCommand("authorize_recovery" as never, {}, head));
});

test("reviewed commands POST once with exact envelope and service header", async () => {
  const original = globalThis.fetch;
  const ledger = new CommandLedger();
  const review = ledger.prepare("pause", { paused: true }, head);
  assert.equal(review.phase, "review");
  let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls += 1;
    assert.equal(url, "/api/commands");
    assert.equal(options?.method, "POST");
    assert.equal(options?.credentials, "omit");
    assert.equal(options?.redirect, "error");
    assert.equal(options?.cache, "no-store");
    assert.deepEqual(options?.headers, {
      Authorization: "Bearer synthetic-session",
      "Content-Type": "application/json",
      "X-Lab-Command": "1",
      Accept: "application/json",
    });
    assert.equal(
      options?.body,
      JSON.stringify(review.phase === "review" && review.command),
    );
    return Response.json({ paused: true, head: nextHead });
  };
  try {
    const pending = ledger.send("synthetic-session", head);
    assert.equal(ledger.state.phase, "sending");
    assert.equal(commandsBlocked(ledger.state), true);
    await assert.rejects(
      () => ledger.send("synthetic-session", head),
      /unsent reviewed/,
    );
    assert.equal((await pending).phase, "acknowledged");
    assert.equal(calls, 1);
  } finally {
    globalThis.fetch = original;
  }
});

test("a changed head prevents a send without inventing a replacement identity", async () => {
  const ledger = new CommandLedger();
  const review = ledger.prepare(
    "create_question",
    { text: "Synthetic question" },
    head,
  );
  await assert.rejects(
    () => ledger.send("token", nextHead),
    /snapshot changed/,
  );
  assert.equal(ledger.state, review);
});

test("an opposite pause receipt remains uncertain for pause and resume", async () => {
  const original = globalThis.fetch;
  try {
    for (const paused of [true, false]) {
      globalThis.fetch = async () => Response.json({ paused: !paused, head: nextHead });
      const ledger = new CommandLedger();
      ledger.prepare("pause", { paused }, head);
      assert.equal((await ledger.send("synthetic-session", head)).phase, "uncertain");
      assert.equal(commandsBlocked(ledger.state), true);
    }
  } finally {
    globalThis.fetch = original;
  }
});

test("nested specification numbers cannot round, overflow or underflow before review", () => {
  for (const token of ["9007199254740993", "-9007199254740993", "9007199254740991.1", "9.007199254740993e15", "1e999", "-1e999", "1e-999", "1.0000000000000001", "-0"]) {
    assert.throws(() => parseSpecification(`{"nested":[{"value":${token}}]}`), /cannot preserve/);
  }
  for (const value of [Infinity, -Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, -0]) {
    assert.throws(() => prepareCommand("propose_experiment", { specification: { nested: [value] } }, head, "synthetic-command"), /cannot preserve/);
  }
});

test("safe decimals and numeric-looking strings survive specification review unchanged", () => {
  const source = '{"nested":[0.1,-2.75,1.2300,1e-7,5e3,9007199254740991],"label":"9007199254740993 and 1e999; escaped \\"quoted\\""}';
  const specification = parseSpecification(source);
  assert.deepEqual(specification.nested, [0.1, -2.75, 1.23, 1e-7, 5000, Number.MAX_SAFE_INTEGER]);
  assert.equal(specification.label, '9007199254740993 and 1e999; escaped "quoted"');
  const command = prepareCommand("propose_experiment", { specification }, head, "synthetic-command");
  assert.deepEqual(command.payload.specification, specification);
});

test("ambiguous network, 5xx, malformed and incomplete acknowledgements block replacement commands", async () => {
  const original = globalThis.fetch;
  const transports = [
    async () => {
      throw new TypeError("network ended");
    },
    async () => new Response("Gateway failure", { status: 502 }),
    async () => new Response("not JSON", { status: 200 }),
    async () => Response.json({ head: nextHead }),
  ];
  try {
    for (const transport of transports) {
      globalThis.fetch = transport;
      const ledger = new CommandLedger();
      const review = ledger.prepare(
        "record",
        { record: { statement: "Synthetic" } },
        head,
      );
      const result = await ledger.send("token", head);
      assert.equal(result.phase, "uncertain");
      assert.equal(commandsBlocked(result), true);
      assert.equal(
        result.phase !== "idle" &&
          review.phase === "review" &&
          result.command.command_id,
        review.phase === "review" && review.command.command_id,
      );
      assert.equal(ledger.discardReview().phase, "uncertain");
      assert.throws(
        () => ledger.prepare("pause", { paused: true }, nextHead),
        /Resolve the pending/,
      );
      await assert.rejects(
        () => ledger.send("token", nextHead),
        /unsent reviewed/,
      );
    }
  } finally {
    globalThis.fetch = original;
  }
});

test("timeout is an ambiguous outcome, never a failed-unsent assumption", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async (_url, options) =>
    new Promise<Response>((_resolve, reject) =>
      options?.signal?.addEventListener("abort", () =>
        reject(new Error("aborted")),
      ),
    );
  try {
    const ledger = new CommandLedger();
    ledger.prepare("pause", { paused: true }, head);
    assert.equal((await ledger.send("token", head, 2)).phase, "uncertain");
  } finally {
    globalThis.fetch = original;
  }
});

test("explicit service refusal keeps the original envelope and never reflects internal error bodies", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response("private exception details", { status: 409 });
  try {
    const ledger = new CommandLedger();
    ledger.prepare("pause", { paused: true }, head);
    const state = await ledger.send("token", head);
    assert.equal(state.phase, "rejected");
    assert.equal(
      state.phase === "rejected" && state.message.includes("private"),
      false,
    );
  } finally {
    globalThis.fetch = original;
  }
});

test("proposal parsing rejects transport IDs and preserves exact nano-dollar budgets", () => {
  assert.deepEqual(
    parseSpecification(
      '{"operation":"synthetic evaluation","model_id":"synthetic-model"}',
    ),
    { operation: "synthetic evaluation", model_id: "synthetic-model" },
  );
  for (const value of ["[]", "{}", "null", "bad", '{"command_id":"new"}'])
    assert.throws(() => parseSpecification(value));
  assert.equal(reservationNanos("0.000000001"), 1);
  assert.equal(reservationNanos("1.234567891"), 1_234_567_891);
  for (const value of [
    "-1",
    "0.0000000001",
    "1e9",
    "Infinity",
    "999999999999999999999",
  ])
    assert.throws(() => reservationNanos(value));
});
