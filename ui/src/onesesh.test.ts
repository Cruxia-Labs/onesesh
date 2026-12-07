import assert from "node:assert/strict";
import test from "node:test";
import { branchLabel, modeLabel, orderedMessages, parseHumanSnapshot } from "./onesesh.ts";
import type { HumanSnapshot } from "./onesesh.ts";

const empty: HumanSnapshot = { schema_version: 1, session_id: "human-1", version: 0,
  focus_branch_id: null, messages: [], attention_events: [], head: "head-1", read_only: true };
test("empty snapshot invents no messages, focus or modes", () => {
  assert.deepEqual(orderedMessages(parseHumanSnapshot(empty)), []);
  assert.equal(branchLabel(null, []), "No investigation selected");
  assert.equal(modeLabel(undefined), "Mode not recorded");
});
test("snapshot validation fails closed on malformed identity and messages", () => {
  for (const value of [null, {}, { ...empty, read_only: false }, { ...empty, schema_version: 2 },
    { ...empty, version: -1 }, { ...empty, version: Infinity }, { ...empty, session_id: "" },
    { ...empty, focus_branch_id: {} }, { ...empty, messages: [{}] },
    { ...empty, attention_events: [{ ordinal: 1, from_branch_id: null, to_branch_id: "a" }] }]) {
    assert.throws(() => parseHumanSnapshot(value));
  }
});
test("messages are ordered without changing supplied evidence or inventing role", () => {
  const input = { ...empty, version: 4, focus_branch_id: "b", messages: [
    { message_id: "two", text: "A tangent", branch_id: "b", ordinal: 4 },
    { message_id: "one", text: "Original question", branch_id: "a", ordinal: 2 },
  ], attention_events: [
    { ordinal: 3, from_branch_id: "a", to_branch_id: "b", after_message_id: "one" },
    { ordinal: 1, from_branch_id: null, to_branch_id: "a", after_message_id: null },
  ] };
  const before = JSON.stringify(input);
  assert.deepEqual(orderedMessages(parseHumanSnapshot(input)).map((m) => m.message_id), ["one", "two"]);
  assert.equal(JSON.stringify(input), before);
});
test("version and shared ordinal sequence must describe the complete history", () => {
  const message = { message_id: "one", text: "Question", branch_id: null, ordinal: 1 };
  assert.doesNotThrow(() => parseHumanSnapshot({ ...empty, version: 1, messages: [message] }));
  for (const value of [
    { ...empty, messages: [message] },
    { ...empty, version: 1 },
    { ...empty, version: 1, messages: [{ ...message, ordinal: 0 }] },
    { ...empty, version: 1, messages: [{ ...message, ordinal: 2 }] },
    { ...empty, version: 2, messages: [message, { ...message, message_id: "two", ordinal: 3 }] },
  ]) assert.throws(() => parseHumanSnapshot(value));
});
test("attention requires exact predecessor and focus, including final focus", () => {
  const message = { message_id: "one", text: "Question", branch_id: null, ordinal: 1 };
  const event = { ordinal: 2, from_branch_id: null, to_branch_id: "a", after_message_id: "one" };
  const valid = { ...empty, version: 2, focus_branch_id: "a", messages: [message], attention_events: [event] };
  assert.doesNotThrow(() => parseHumanSnapshot(valid));
  for (const value of [
    { ...empty, focus_branch_id: "a" },
    { ...valid, focus_branch_id: null },
    { ...valid, messages: [{ ...message, branch_id: "a" }] },
    { ...valid, attention_events: [{ ...event, from_branch_id: "other" }] },
    { ...valid, attention_events: [{ ...event, after_message_id: null }] },
    { ...valid, attention_events: [{ ...event, after_message_id: "missing" }] },
    { ...valid, version: 3, messages: [message, { ...message, message_id: "later", ordinal: 3, branch_id: "a" }],
      attention_events: [{ ...event, after_message_id: "later" }] },
    { ...valid, version: 4, messages: [message, { ...message, message_id: "later", ordinal: 3, branch_id: "a" }],
      attention_events: [event, { ...event, ordinal: 4, from_branch_id: "a" }] },
  ]) assert.throws(() => parseHumanSnapshot(value));
});
test("duplicate identity and event ordering ambiguity are rejected", () => {
  const message = { message_id: "one", text: "Question", branch_id: null, ordinal: 1 };
  assert.throws(() => parseHumanSnapshot({ ...empty, messages: [message, { ...message, ordinal: 2 }] }));
  assert.throws(() => parseHumanSnapshot({ ...empty, messages: [message, { ...message, message_id: "two" }] }));
  assert.throws(() => parseHumanSnapshot({ ...empty, messages: [message], attention_events: [
    { ordinal: 1, from_branch_id: null, to_branch_id: "a", after_message_id: "one" },
  ] }));
});
test("focus and labels are explicit, unknown branches retain their identity", () => {
  const branches = [{ branch_id: "a", label: "First investigation", mode: "execution" as const }];
  assert.equal(branchLabel("a", branches), "First investigation");
  assert.equal(branchLabel("missing", branches), "missing");
  assert.equal(modeLabel(branches[0].mode), "Execution");
  assert.equal(modeLabel("exploration"), "Exploration");
  assert.equal(modeLabel("planning"), "Planning");
});
