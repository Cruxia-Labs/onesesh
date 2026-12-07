import assert from "node:assert/strict";
import test from "node:test";
import {textDigest, visibleRepliesProjection, validateCompleteReply} from "./visibleReplies.ts";
import type {HumanSnapshot} from "./onesesh.ts";
import {advertisedContinuityFixture} from "../tests/continuity158.fixture.ts";
import {advertisedOwnerContinuity} from "./advertisedContinuity.ts";
import {conversationProjection} from "./oneseshProjection.ts";

const sha = "a".repeat(64), session: HumanSnapshot = {schema_version: 1, read_only: true,
  head: sha, session_id: "human", version: 2, focus_branch_id: "branch", attention_events: [],
  messages: [{message_id: "message", ordinal: 2, branch_id: "branch", text: "Initial research question"}]};
const branches = [{branch_id: "branch", label: "Research"}];
async function fixture(text = "Director answer") {
  const source = {session_id: "human", message_id: "message", branch_id: "branch", ordinal: 2,
    text_sha256: await textDigest(session.messages[0].text)};
  return {human_replies: {schema_version: 2, human_session_id: "human", head: sha, read_only: true,
    complete_delivery_asserted: false, scientific_agreement: "not_asserted", excluded_nonassembly_observations: 0,
    human_message_events: [{message_id: "message", ordinal: 2, branch_id: "branch", event_seq: 1,
      event_hash: "b".repeat(64), text_sha256: source.text_sha256, text_bytes: new TextEncoder().encode(session.messages[0].text).length}],
    pending: [], replies: [{event_seq: 10, event_hash: "c".repeat(64), human_session_id: "human",
      investigator_id: "director", branch_id: "branch", purpose: "director", route: "fable",
      execution_id: "execution", attempt_id: "attempt", outcome_id: "outcome", request_sha256: sha,
      response_sha256: sha, response_artifact_sha256: sha, observed_status: "completed", normalized_status: "completed",
      current_execution_status: "completed", needs_reconciliation: false, text, text_sha256: await textDigest(text),
      text_size_bytes: new TextEncoder().encode(text).length, text_omission: null,
      origin: {kind: "finite_director", root_sha256: sha, batch_id: "batch", submission_sha256: sha, claim_sha256: sha,
        initial_source: source}}]}};
}

test("V2 director origin and actual owner source survive explicit whitelisting", async () => {
  const raw = await fixture(), before = JSON.stringify(raw);
  const view = await visibleRepliesProjection(raw, session, branches);
  assert.equal(view.available, true);
  if (!view.available) return;
  const entry = view.entries[1]; assert.equal(entry.kind, "reply");
  if (entry.kind === "reply") assert.deepEqual(entry.reply.origin, raw.human_replies.replies[0].origin);
  assert.equal(JSON.stringify(raw), before);
});

test("V2 closed origin, owner/message/ordinal/branch and purpose mismatches fail closed", async () => {
  const base = await fixture();
  const edits: ((r: any) => void)[] = [
    r => delete r.origin, r => r.origin.kind = "guessed_director", r => r.origin.raw = "PRIVATE",
    r => r.origin.root_sha256 = "invalid", r => r.origin.batch_id = "not a valid id",
    r => r.origin.initial_source.session_id = "foreign", r => r.origin.initial_source.message_id = "foreign",
    r => r.origin.initial_source.branch_id = "foreign", r => r.origin.initial_source.ordinal = 3,
    r => r.origin.initial_source.text_sha256 = sha, r => r.origin.initial_source.secret = "PRIVATE",
    r => r.purpose = "discussion"];
  for (const edit of edits) {
    const changed = structuredClone(base); edit(changed.human_replies.replies[0]);
    assert.equal((await visibleRepliesProjection(changed, session, branches)).available, false);
  }
});

test("V2 complete text revalidates provenance as well as every original identity", async () => {
  const raw = await fixture("é".repeat(40000));
  const full: any = {...raw.human_replies.replies[0], schema_version: 2, read_only: true,
    head: "d".repeat(64), complete_normalized_text: true};
  const row: any = raw.human_replies.replies[0];
  row.text = null; row.text_omission = "snapshot_text_budget"; row.complete_text_outcome_id = "outcome";
  const view = await visibleRepliesProjection(raw, session, branches);
  assert.equal(view.available, true); if (!view.available || view.entries[1].kind !== "reply") return;
  const expected = view.entries[1].reply;
  assert.equal((await validateCompleteReply(full, expected, sha)).text.length, 40000);
  for (const mutate of [
    (r: any) => r.schema_version = 1, (r: any) => r.origin.batch_id = "other",
    (r: any) => r.origin.claim_sha256 = "b".repeat(64), (r: any) => r.origin.initial_source.message_id = "other",
    (r: any) => r.origin.kind = "assembly_investigator", (r: any) => r.text += "x",
    (r: any) => r.normalized_status = "refused", (r: any) => r.attempt_id = "other"]) {
    const bad = structuredClone(full); mutate(bad);
    await assert.rejects(validateCompleteReply(bad, expected, sha));
  }
});

test("V2 late uncertainty hides text without rewriting the original completed observation", async () => {
  const raw = await fixture(); const row: any = raw.human_replies.replies[0];
  Object.assign(row, {normalized_status: "uncertain", current_execution_status: "uncertain", needs_reconciliation: true,
    response_sha256: null, text: null, text_sha256: null, text_size_bytes: null,
    text_omission: "unverified_or_uncertain", complete_text_outcome_id: null});
  const view = await visibleRepliesProjection(raw, session, branches);
  assert.equal(view.available, true);
  if (view.available && view.entries[1].kind === "reply") {
    assert.equal(view.entries[1].reply.observed_status, "completed");
    assert.equal(view.entries[1].reply.text, null);
  }
});

test("refusal status preserves empty normalized wording without inventing private text", async () => {
  const raw = await fixture(""); const row = raw.human_replies.replies[0];
  Object.assign(row, {observed_status: "refused", normalized_status: "refused", current_execution_status: "refused"});
  const view = await visibleRepliesProjection(raw, session, branches);
  assert.equal(view.available, true);
  if (view.available && view.entries[1].kind === "reply") assert.equal(view.entries[1].reply.text, "");
});

test("successor advertisement explicitly joins reply2 and continuity2; old registry cannot carry new replies", () => {
  const raw: any = advertisedContinuityFixture();
  raw.human_continuity.schema = "onesesh-continuity/2";
  for (const input of raw.human_continuity.inputs) if (input.destination) input.destination.assembly_membership = "current";
  raw.human_replies.schema_version = 2;
  raw.supported_read_models = {schema: "onesesh-supported-read-models/2", human_continuity: "onesesh-continuity/2",
    human_replies: "onesesh-visible-replies/2"};
  const read = (value: any) => advertisedOwnerContinuity(value, conversationProjection(value));
  assert.equal(read(raw).phase, "ready");
  for (const change of [
    (v: any) => v.supported_read_models.schema = "onesesh-supported-read-models/1",
    (v: any) => v.supported_read_models.human_replies = "onesesh-visible-replies/1",
    (v: any) => delete v.supported_read_models.human_replies,
    (v: any) => v.supported_read_models.dispatch = true,
    (v: any) => v.human_replies.schema_version = 1,
    (v: any) => v.human_continuity.schema = "onesesh-continuity/1"]) {
    const bad = structuredClone(raw); change(bad); assert.equal(read(bad).phase, "unavailable");
  }
});
