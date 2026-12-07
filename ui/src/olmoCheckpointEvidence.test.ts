import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import test from "node:test";
import {checkpointGrantId, parseCheckpointEvidence, verifyCheckpointSelection} from "./olmoCheckpointEvidence.ts";
import {conversationCanonical} from "./rustConversation.ts";
import {trainingLoss} from "./olmoTrainingLoss.ts";

const digest = (s: string) => createHash("sha256").update(s).digest("hex");
function packet(alter?: (proof: any) => void) {
  const ref = (step: number) => "backend_checkpoint_" + digest(String(step));
  const reports: Record<string, string> = {writer: JSON.stringify({checkpoint_handoff: {
    published: {boundary2: {reference_id: ref(2)}, final3: {reference_id: ref(3)}}}})};
  const sources: Record<string, any> = {parent: {attempt_financially_settled: true}};
  const restorations: Record<string, any> = {};
  for (const step of [2,3]) {
    const role = "read_update" + step;
    const reader = {reference_id: ref(step), completed_updates: step};
    // Large integers, decimal spelling, multibyte text and delimiter-like strings survive byte verification.
    reports[role] = '{"cpu":1.0,"inode":9007199254740993,"note":"雪 } ,","reader":' + JSON.stringify(reader) + '}';
    restorations[role] = {...reader, result_sha256: digest(reports[role])};
  }
  for (const [role, text] of Object.entries(reports)) {
    sources[role] = {result_bytes: Buffer.byteLength(text), result_sha256: digest(text), attempt_id: "one",
      readback_command_id: "olmo-readback-" + digest("olmo-" + role + "-start-one"), readback_receipt_head: digest(role),
      attempt_financially_settled: role !== "writer"};
  }
  const proof = {schema: "olmo-retained-checkpoint-pair/1", campaign_sha256: digest("campaign"), activation_id: digest("activation"),
    generation: "generated", head: digest("head"), sequence: 42, sources, restorations, four_role_accounting:{unsettled_roles:["writer"]}};
  alter?.(proof);
  const body = Object.keys(reports).sort().map(role => JSON.stringify(role) + ":" + reports[role]).join(",");
  return new TextEncoder().encode('{"proof":' + JSON.stringify(proof) + ',"results":{' + body + '},"schema":"olmo-checkpoint-operator-evidence/1"}');
}

test("source-bound reader receipts preserve original numerical bytes and distinguish cost status", async () => {
  const result = await parseCheckpointEvidence(packet());
  assert.deepEqual(result.checkpoints.map(row => row.step),[2,3]);
  assert.deepEqual(result.unsettled,["writer"]);
  assert.equal(result.sequence,42);
  for (const edit of [(p: any) => {p.sources.writer.result_bytes--;},
                      (p: any) => {p.sources.read_update3.result_sha256 = digest("other");},
                      (p: any) => {p.restorations.read_update2.reference_id = p.restorations.read_update3.reference_id;},
                      (p: any) => {p.sources.read_update3.attempt_id = "different";},
                      (p: any) => {p.four_role_accounting.unsettled_roles = []; }]) {
    await assert.rejects(parseCheckpointEvidence(packet(edit)));
  }
});

test("the grant receipt selects one investigator's original local-only packet", async () => {
  const investigation = "generated-investigation", hash = digest("packet");
  const id = await checkpointGrantId(investigation), key = "scientific_grant:" + id;
  assert.notEqual(id,await checkpointGrantId("different"));
  const request = {schema_version:2, command_id:id, type:"science.grant", expected_head:null, preconditions:{[key]:0},
    payload:{grant_id:id,investigation_id:investigation,active:true,artifact_sha256:hash,provider_disclosure:false}};
  const receipt = {command_id:id, head:digest("head"), sequence:1, outcome:{entity_key:key,version:1},
    request_hash:digest(conversationCanonical(request))};
  await verifyCheckpointSelection(receipt,id,investigation,hash);
  for (const other of [{...receipt,command_id:"other"},{...receipt,request_hash:digest("different")},
    {...receipt,outcome:{entity_key:key,version:2}}]) {
    await assert.rejects(verifyCheckpointSelection(other,id,investigation,hash));
  }
});

test("a partial or incomparable loss series never becomes a measurement", () => {
  const episodes = ["one", "two"], tokens = 3, writerHash = digest("writer");
  const makeWriter = () => ({lifecycle: {initial_trainer_step:0, final_trainer_step:3, updates_completed_here:3,
    config:{global_updates:3, episode_ids:episodes},
    update_receipts:[5,4,7].map((sum,i) => ({optimizer_steps:i+1,world_size:1,global_episodes:2,
      global_supervised_tokens:tokens,global_episode_ids:episodes,global_loss_sum:sum,global_loss_mean:Math.fround(sum/tokens)})),
  }});
  const valid = trainingLoss(makeWriter(), writerHash);
  assert.ok(valid);
  assert.deepEqual(valid.means, [Math.fround(5/3), Math.fround(4/3), Math.fround(7/3)]);
  for (const changed of [{global_episode_ids: [...episodes].reverse()}, {global_supervised_tokens: 4},
    {optimizer_steps: 1}, {global_loss_mean: 4/3}, {global_loss_sum: Infinity}, {global_loss_sum: true}]) {
    const writer = makeWriter();
    Object.assign(writer.lifecycle.update_receipts[1], changed);
    assert.equal(trainingLoss(writer,writerHash), null);
  }
  assert.equal(trainingLoss({},writerHash), null);
});
