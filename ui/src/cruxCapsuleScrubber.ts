/** Pure TypeScript `.crux` (`CANON_VERSION = 2`) Capsule Scrubber & `HONESTY.md` Contract Validator. */

export interface CruxTsaWitnessSummary {
  status: string;
  tsa_cert_sha256: string;
  gen_time_utc: string;
}

export interface CruxFrameState {
  sequence: number;
  event_type: string;
  command_id: string;
  head: string;
  active_profiles: string[];
  active_investigations: string[];
  grant_count: number;
  queue_states: Record<string, string>;
}

export interface CruxStudioDossier {
  capsule_id: string;
  episode_id: string;
  canon_version: number;
  generation: string;
  event_count: number;
  manifest_files?: Record<string, unknown>;
  verification: {
    ok: boolean;
    ledger_head?: string;
    head?: string;
    receipt_hash?: string;
    causal_turns_verified?: number;
    tsa_witnesses?: Record<string, CruxTsaWitnessSummary>;
  };
  honesty_contract: {
    mind_excluded_from_manifest_files: boolean;
    mind_present: boolean;
    mind_badge: string;
  };
  frames: CruxFrameState[];
}

export interface CruxScrubberAudit {
  valid: boolean;
  reasons: string[];
  canonVersionOk: boolean;
  mindExcludedOk: boolean;
  tsaVerifiedOk: boolean;
  frameContinuityOk: boolean;
}

const HEX64 = /^[0-9a-f]{64}$/;

export function auditCruxStudioDossier(dossier: CruxStudioDossier, requireTsa = true): CruxScrubberAudit {
  const reasons: string[] = [];

  const canonVersionOk = dossier.canon_version === 2;
  if (!canonVersionOk) {
    reasons.push(`Expected canon_version === 2, got ${String(dossier.canon_version)}`);
  }

  const manifestKeys = Object.keys(dossier.manifest_files ?? {});
  const hasMindInManifest = manifestKeys.some(k => k.startsWith("mind/"));
  const mindExcludedOk = dossier.honesty_contract.mind_excluded_from_manifest_files === true && !hasMindInManifest;
  if (!mindExcludedOk) {
    reasons.push("HONESTY.md violation: mind/ model weights must be excluded from manifest.files");
  }

  if (!dossier.verification?.ok) {
    reasons.push("Offline cryptographic verification (ER1 + onesesh.rust.event.v1) did not pass");
  }

  const head = dossier.verification?.ledger_head ?? dossier.verification?.head ?? "";
  if (!HEX64.test(head)) {
    reasons.push("Invalid or missing 64-hex ledger_head in verification record");
  }

  let tsaVerifiedOk = true;
  if (requireTsa) {
    const witnesses = dossier.verification?.tsa_witnesses ?? {};
    const predOk = witnesses.prediction?.status === "VERIFIED_TSA";
    const headOk = witnesses.head?.status === "VERIFIED_TSA";
    tsaVerifiedOk = predOk && headOk;
    if (!tsaVerifiedOk) {
      reasons.push("Missing VERIFIED_TSA witness on prediction or head commitment");
    }
  }

  let frameContinuityOk = dossier.frames.length === dossier.event_count && dossier.frames.length > 0;
  for (let i = 0; i < dossier.frames.length; i += 1) {
    if (dossier.frames[i].sequence !== i + 1) {
      frameContinuityOk = false;
      break;
    }
  }
  if (!frameContinuityOk) {
    reasons.push("Timeline frames are empty or non-contiguous (expected 1..N)");
  }

  return {
    valid: reasons.length === 0,
    reasons,
    canonVersionOk,
    mindExcludedOk,
    tsaVerifiedOk,
    frameContinuityOk,
  };
}

export function scrubCapsuleFrame(dossier: CruxStudioDossier, sequence: number): CruxFrameState {
  if (dossier.frames.length === 0) {
    throw new Error("Capsule contains zero timeline frames");
  }
  const clamped = Math.max(1, Math.min(dossier.frames.length, Math.trunc(sequence)));
  return dossier.frames[clamped - 1];
}
