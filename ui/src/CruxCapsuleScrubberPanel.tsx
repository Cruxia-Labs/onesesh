import {useState} from "react";
import {
  auditCruxStudioDossier,
  scrubCapsuleFrame,
  type CruxStudioDossier,
} from "./cruxCapsuleScrubber.ts";

/** Interactive `.crux` (`CANON_VERSION = 2`) Capsule Timeline Scrubber (`Buto Studio` integration).
 * Purely read-only inspection of offline-verified capsule dossiers; never dispatches mutations. */
export function CruxCapsuleScrubberPanel() {
  const [rawJson, setRawJson] = useState("");
  const [dossier, setDossier] = useState<CruxStudioDossier | null>(null);
  const [sequence, setSequence] = useState(1);
  const [error, setError] = useState("");

  function loadDossier() {
    setError("");
    try {
      const parsed = JSON.parse(rawJson) as {capsules?: CruxStudioDossier[]} | CruxStudioDossier;
      const target = "capsules" in parsed && Array.isArray(parsed.capsules) ? parsed.capsules[0] : (parsed as CruxStudioDossier);
      if (!target || typeof target !== "object" || !Array.isArray(target.frames)) {
        throw new Error("Expected a `1sesh studio <capsule>.crux --dump-json` dossier object.");
      }
      setDossier(target);
      setSequence(Math.max(1, target.frames.length));
    } catch (err) {
      setDossier(null);
      setError(err instanceof Error ? err.message : "Invalid .crux studio JSON.");
    }
  }

  const audit = dossier ? auditCruxStudioDossier(dossier, false) : null;
  const frame = dossier && dossier.frames.length > 0 ? scrubCapsuleFrame(dossier, sequence) : null;

  return (
    <details className="rc-stack" aria-label="Crux capsule timeline scrubber">
      <summary>Buto · .crux capsule timeline scrubber (CANON_VERSION = 2)</summary>
      <p className="rc-muted">
        Paste output from <code>1sesh studio &lt;episode&gt;.crux --dump-json</code> to scrub event-by-event belief state
        and audit <code>HONESTY.md</code> <code>mind/</code>-exclusion offline. Read-only; grants zero execution permission.
      </p>
      <textarea
        rows={4}
        placeholder='{"capsule_id":"exp-p2.crux","canon_version":2,...}'
        value={rawJson}
        onChange={e => setRawJson(e.target.value)}
      />
      <button type="button" disabled={!rawJson.trim()} onClick={loadDossier}>
        Load .crux timeline dossier
      </button>
      {error && <p role="alert">{error}</p>}
      {dossier && audit && (
        <div className="rc-stack">
          <p>
            <strong>{dossier.capsule_id}</strong> · Episode <code>{dossier.episode_id}</code> ·{" "}
            {audit.valid ? "OFFLINE AUDIT PASSED" : `AUDIT FAILED (${audit.reasons.join("; ")})`}
          </p>
          <p className="rc-muted">{dossier.honesty_contract.mind_badge}</p>
          {frame && (
            <>
              <label htmlFor="rc-crux-scrubber">
                Sequence {frame.sequence} / {dossier.frames.length}: <code>{frame.event_type}</code> (<code>{frame.command_id}</code>)
              </label>
              <input
                id="rc-crux-scrubber"
                type="range"
                min={1}
                max={dossier.frames.length}
                value={frame.sequence}
                onChange={e => setSequence(Number(e.target.value))}
              />
              <pre>{JSON.stringify(frame, null, 2)}</pre>
            </>
          )}
        </div>
      )}
    </details>
  );
}
