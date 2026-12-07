import assert from "node:assert/strict";
import test from "node:test";
import {
  prepareCatechismAdoptChild,
  prepareCatechismInvestigate,
  prepareCatechismReopen,
  prepareCatechismRunCheck,
  prepareCatechismTeach,
  verifyCatechismPreparedReview,
} from "./catechismActions.ts";
import {
  conversationCanonical,
  conversationSha,
  type ConversationInfo,
  type ConversationInvestigation,
  type ConversationSession,
} from "./rustConversation.ts";

const info: ConversationInfo = {
  schema_version: 2,
  generation: "onesesh-local-fixture",
  sequence: 12,
  head: "3ae977a9e96ddc92ec2a84dbdbce4f8f7b51cbc7024e1d4a516ae0679ff44876",
};

const session: ConversationSession = {
  id: "main",
  version: 3,
  focus: {version: 2, investigation: "inv-001"},
};

const investigation: ConversationInvestigation = {
  id: "inv-001",
  session: "main",
  version: 4,
  question: "Does discrepancy consolidation reduce post-edit error below parent?",
  mode: "execution",
};

test("all 5 Catechism actions produce verified /v2 canonical JSON review envelopes with dispatchAuthorized=false", async () => {
  const investigate = await prepareCatechismInvestigate(info, session, {
    investigationId: "inv-002",
    question: "Test fork hypothesis from parent checkpoint",
    commandId: "cmd-inv-002",
  });
  assert.equal(investigate.action, "investigate");
  assert.equal(investigate.route, "/v2/commands");
  assert.equal(investigate.dispatchAuthorized, false);
  assert.equal(investigate.envelope.type, "investigation.create");
  assert.deepEqual(investigate.envelope.preconditions, {"session:main": 3, "investigation:inv-002": 0});

  const runCheck = await prepareCatechismRunCheck(info, investigation, {
    itemId: "q-check-01",
    checkpointId: "ckpt-parent-0",
    profileId: "local-tiny-cpu-v1",
    commandId: "cmd-check-01",
  });
  assert.equal(runCheck.action, "run_check");
  assert.equal(runCheck.envelope.type, "queue.enqueue");
  assert.equal(runCheck.envelope.payload.operation, "catechism_run_check");

  const teach = await prepareCatechismTeach(info, investigation, {
    itemId: "q-teach-01",
    parentCheckpointId: "ckpt-parent-0",
    childCheckpointId: "ckpt-child-01",
    updates: 4,
    learningRateMicros: 1000,
    commandId: "cmd-teach-01",
  });
  assert.equal(teach.action, "teach");
  assert.equal(teach.envelope.type, "queue.enqueue");
  assert.equal(teach.envelope.payload.operation, "catechism_teach_child");

  const adoptQueue = await prepareCatechismAdoptChild(info, investigation, {
    mode: "queue",
    itemId: "q-adopt-01",
    parentCheckpointId: "ckpt-parent-0",
    childCheckpointId: "ckpt-child-01",
    decision: "adopted",
    commandId: "cmd-adopt-01",
  });
  assert.equal(adoptQueue.action, "adopt_child");
  assert.equal(adoptQueue.route, "/v2/commands");
  assert.equal(adoptQueue.envelope.payload.operation, "catechism_adopt_child");

  const adoptGrant = await prepareCatechismAdoptChild(info, investigation, {
    mode: "grant",
    grantId: "g-adopt-ckpt-child-01",
    artifactSha256: "a".repeat(64),
    commandId: "cmd-grant-01",
  });
  assert.equal(adoptGrant.action, "adopt_child");
  assert.equal(adoptGrant.route, "/v2/science/commands");
  assert.equal(adoptGrant.envelope.type, "science.grant");

  const reopen = await prepareCatechismReopen(info, session, investigation, {commandId: "cmd-reopen-01"});
  assert.equal(reopen.action, "reopen");
  assert.equal(reopen.envelope.type, "session.set_focus");
  assert.equal(reopen.returnReadPath, "/v2/sessions/main/investigations/inv-001/return");

  for (const packet of [investigate, runCheck, teach, adoptQueue, adoptGrant, reopen]) {
    assert.equal(packet.requestJson, conversationCanonical(packet.envelope));
    assert.equal(packet.requestHash, await conversationSha(packet.requestJson));
    const roundtripped = await verifyCatechismPreparedReview(JSON.stringify(packet));
    assert.deepEqual(roundtripped, packet);
  }
});

test("floating-point learning rates, tampered hashes, or dispatchAuthorized=true are rejected", async () => {
  await assert.rejects(
    prepareCatechismTeach(info, investigation, {
      itemId: "q-teach-float",
      parentCheckpointId: "ckpt-parent-0",
      childCheckpointId: "ckpt-child-01",
      updates: 4,
      learningRateMicros: 0.001,
    }),
  );

  const packet = await prepareCatechismRunCheck(info, investigation, {
    itemId: "q-check-02",
    checkpointId: "ckpt-parent-0",
    profileId: "catechism-qwen25-7b-l4-v1",
    commandId: "cmd-check-02",
  });

  await assert.rejects(
    verifyCatechismPreparedReview(JSON.stringify({...packet, dispatchAuthorized: true})),
  );
  await assert.rejects(
    verifyCatechismPreparedReview(JSON.stringify({...packet, requestHash: "f".repeat(64)})),
  );
});
