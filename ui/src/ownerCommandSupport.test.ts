import assert from "node:assert/strict";
import test from "node:test";
import { parseSnapshot } from "./model.ts";
import { workbenchCommands, WORKBENCH_COMMANDS } from "./ownerCommandSupport.ts";

const snapshot = { schema_version: 1, read_only: true, head: "revision", paused: true,
  questions: [], branches: [], models: [], runs: [], records: [], budget: {} };

test("legacy owner service retains its original workbench commands", () => {
  assert.deepEqual(workbenchCommands(parseSnapshot(snapshot)), [...WORKBENCH_COMMANDS]);
  assert.deepEqual(workbenchCommands(null), []);
});

test("explicit service support excludes unsupported actions without granting authority", () => {
  const value = parseSnapshot({ ...snapshot, supported_owner_commands:
    ["human_message", "create_question", "create_branch", "pause", "future_command"] });
  const before = JSON.stringify(value);
  assert.deepEqual(workbenchCommands(value), ["create_question", "create_branch", "pause"]);
  assert.equal(JSON.stringify(value), before);
  assert.deepEqual(workbenchCommands(parseSnapshot({ ...snapshot, supported_owner_commands: [] })), []);
});

test("malformed command declarations do not fall back to legacy support", () => {
  for (const declaration of [null, false, "pause", ["pause", 1], ["pause", "pause"]]) {
    assert.throws(() => parseSnapshot({ ...snapshot, supported_owner_commands: declaration }),
      /supported command declaration/);
  }
});
