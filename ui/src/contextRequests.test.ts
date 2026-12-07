import { test } from "node:test";
import assert from "node:assert/strict";
import { contextRequests } from "./contextRequests.ts";
import type { PendingReply, ReplyTimeline, VisibleReply } from "./visibleReplies.ts";

const request = (values: Partial<PendingReply> = {}): PendingReply => ({
  investigator_id: "investigator-a", branch_id: "branch-a", execution_id: "execution-a",
  attempt_id: "attempt-a", request_sha256: "a".repeat(64), claim_event_seq: 2,
  status: "running", needs_reconciliation: false, ...values,
});
const timeline = (pending: PendingReply[]): Extract<ReplyTimeline, {available: true}> => ({
  available: true, head: "b".repeat(64), pending, entries: [], excluded: 0,
});

test("missing or unverified reply section cannot supply request references", () => {
  assert.deepEqual(contextRequests(undefined), []);
  assert.deepEqual(contextRequests({available: false, reason: "unverified"}), []);
});

test("choices preserve exact attempt and request rather than current focus", () => {
  const value = timeline([request(),request({attempt_id: "attempt-b",claim_event_seq: 3}),
    request({request_sha256: "c".repeat(64),claim_event_seq: 4})]);
  const choices = contextRequests(value);
  assert.equal(choices.length,3);
  assert.equal(new Set(choices.map(x=>x.key)).size,3);
  assert.deepEqual(choices.map(x=>x.event_seq),[2,3,4]);
  assert.equal(choices[1].attempt_id,"attempt-b");
});

test("a later observation of the same request does not duplicate its choice", () => {
  const value = timeline([request()]);
  const reply = {...request(),event_seq:5,text:"private-looking synthetic text not copied",
    origin:{opaque:"not copied"}} as unknown as VisibleReply;
  value.entries.push({kind:"reply",event_seq:5,reply});
  const choices = contextRequests(value);
  assert.equal(choices.length,1);
  assert.equal(choices[0].source,"reply");
  assert.equal(choices[0].event_seq,5);
  assert.equal(JSON.stringify(choices).includes("synthetic text"),false);
  assert.equal("origin" in choices[0],false);
});

test("conflicting ownership fails closed without changing the supplied timeline", () => {
  const value = timeline([request(),request({branch_id:"foreign-branch"})]);
  const before = JSON.stringify(value);
  assert.throws(()=>contextRequests(value),/ownership/);
  assert.equal(JSON.stringify(value),before);
});
