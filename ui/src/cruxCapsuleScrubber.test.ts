import assert from "node:assert/strict";
import test from "node:test";
import {
  auditCruxStudioDossier,
  scrubCapsuleFrame,
  type CruxStudioDossier,
} from "./cruxCapsuleScrubber.ts";

function sampleDossier(): CruxStudioDossier {
  return {
    capsule_id: "exp-p2.crux",
    episode_id: "exp-p2-20261207",
    canon_version: 2,
    generation: "onesesh-local-8a61ceaa",
    event_count: 3,
    manifest_files: {
      "events/events.jsonl": {sha256: "a".repeat(64)},
      "timelines.json": {sha256: "b".repeat(64)},
    },
    verification: {
      ok: true,
      ledger_head: "09e3a7dc7c500dba366758a056c2d84267797cd4cb3036458bed8793d9cb818f",
      receipt_hash: "sha256:b1db67b4007bb5f2855151b4f5ab578ed78ab7be80486123c8032a776a032184",
      causal_turns_verified: 1,
      tsa_witnesses: {
        prediction: {
          status: "VERIFIED_TSA",
          tsa_cert_sha256: "2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc",
          gen_time_utc: "2026-12-07T06:30:18Z",
        },
        head: {
          status: "VERIFIED_TSA",
          tsa_cert_sha256: "2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc",
          gen_time_utc: "2026-12-07T06:30:18Z",
        },
      },
    },
    honesty_contract: {
      mind_excluded_from_manifest_files: true,
      mind_present: true,
      mind_badge: "UNATTESTED_MODEL_WEIGHTS: mind/ excluded from byte-stability manifest per HONESTY.md",
    },
    frames: [
      {
        sequence: 1,
        event_type: "profile.enroll",
        command_id: "enr-1",
        head: "1".repeat(64),
        active_profiles: ["catechism-qwen25-7b-l4-v1"],
        active_investigations: [],
        grant_count: 0,
        queue_states: {},
      },
      {
        sequence: 2,
        event_type: "investigation.create",
        command_id: "inv-1",
        head: "2".repeat(64),
        active_profiles: ["catechism-qwen25-7b-l4-v1"],
        active_investigations: ["inv-exp-p2"],
        grant_count: 1,
        queue_states: {"q-1": "consume"},
      },
      {
        sequence: 3,
        event_type: "queue.return",
        command_id: "ret-1",
        head: "09e3a7dc7c500dba366758a056c2d84267797cd4cb3036458bed8793d9cb818f",
        active_profiles: ["catechism-qwen25-7b-l4-v1"],
        active_investigations: ["inv-exp-p2"],
        grant_count: 3,
        queue_states: {"q-1": "return"},
      },
    ],
  };
}

test("auditCruxStudioDossier accepts valid CANON_VERSION=2 .crux dossier and scrubs frames 1..N", () => {
  const d = sampleDossier();
  const audit = auditCruxStudioDossier(d, true);
  assert.equal(audit.valid, true);
  assert.equal(scrubCapsuleFrame(d, 1).event_type, "profile.enroll");
  assert.equal(scrubCapsuleFrame(d, 2).queue_states["q-1"], "consume");
  assert.equal(scrubCapsuleFrame(d, 99).sequence, 3);
});

test("auditCruxStudioDossier rejects smuggled mind/ weights inside manifest_files (HONESTY.md violation)", () => {
  const d = sampleDossier();
  d.manifest_files = {...d.manifest_files, "mind/manifest.json": {sha256: "c".repeat(64)}};
  const audit = auditCruxStudioDossier(d, true);
  assert.equal(audit.valid, false);
  assert.equal(audit.mindExcludedOk, false);
});

test("auditCruxStudioDossier rejects missing VERIFIED_TSA witness when requireTsa=true", () => {
  const d = sampleDossier();
  d.verification.tsa_witnesses = {
    prediction: {status: "PENDING_CALENDAR", tsa_cert_sha256: "", gen_time_utc: ""},
  };
  const audit = auditCruxStudioDossier(d, true);
  assert.equal(audit.valid, false);
  assert.equal(audit.tsaVerifiedOk, false);
});
