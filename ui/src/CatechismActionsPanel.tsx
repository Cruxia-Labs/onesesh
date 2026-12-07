import {useState} from "react";
import {
  prepareCatechismAdoptChild,
  prepareCatechismInvestigate,
  prepareCatechismReopen,
  prepareCatechismRunCheck,
  prepareCatechismTeach,
  type CatechismActionKind,
  type CatechismPreparedReview,
} from "./catechismActions.ts";
import type {ConversationInfo, ConversationInvestigation, ConversationSession} from "./rustConversation.ts";

const ACTION_TITLES: Record<CatechismActionKind, string> = {
  investigate: "1. Investigate",
  run_check: "2. Run check",
  teach: "3. Teach",
  adopt_child: "4. Adopt child",
  reopen: "5. Reopen",
};

/** `/v2` Prepared-Command Review Panel for all 5 Catechism actions.
 * Preparing a review packet binds exact canonical JSON bytes and SHA-256 requestHash
 * against the observed `/v2/info` head with `dispatchAuthorized: false`. */
export function CatechismActionsPanel({
  info,
  session,
  investigation,
  busy,
}: {
  info: ConversationInfo;
  session: ConversationSession;
  investigation: ConversationInvestigation;
  busy: boolean;
}) {
  const [selected, setSelected] = useState<CatechismActionKind>("run_check");
  const [newInvestigationId, setNewInvestigationId] = useState(`${investigation.id}-next`);
  const [question, setQuestion] = useState("Does targeted discrepancy teaching reduce post-edit error below parent?");
  const [checkpointId, setCheckpointId] = useState("ckpt-parent-0");
  const [childCheckpointId, setChildCheckpointId] = useState("ckpt-child-01");
  const [profileId, setProfileId] = useState("local-tiny-cpu-v1");
  const [updates, setUpdates] = useState("4");
  const [lrMicros, setLrMicros] = useState("1000");
  const [decision, setDecision] = useState<"adopted" | "rejected">("adopted");
  const [prepared, setPrepared] = useState<CatechismPreparedReview | null>(null);
  const [error, setError] = useState("");

  async function prepare() {
    setError("");
    setPrepared(null);
    try {
      const suffix = String(info.sequence + 1);
      if (selected === "investigate") {
        setPrepared(
          await prepareCatechismInvestigate(info, session, {
            investigationId: newInvestigationId,
            question,
          }),
        );
      } else if (selected === "run_check") {
        setPrepared(
          await prepareCatechismRunCheck(info, investigation, {
            itemId: `q-check-${investigation.id}-${suffix}`,
            checkpointId,
            profileId,
          }),
        );
      } else if (selected === "teach") {
        const parsedUpdates = Number(updates);
        const parsedLr = lrMicros.trim() === "" ? null : Number(lrMicros);
        setPrepared(
          await prepareCatechismTeach(info, investigation, {
            itemId: `q-teach-${investigation.id}-${suffix}`,
            parentCheckpointId: checkpointId,
            childCheckpointId,
            updates: parsedUpdates,
            learningRateMicros: parsedLr,
          }),
        );
      } else if (selected === "adopt_child") {
        setPrepared(
          await prepareCatechismAdoptChild(info, investigation, {
            mode: "queue",
            itemId: `q-${decision}-${investigation.id}-${suffix}`,
            parentCheckpointId: checkpointId,
            childCheckpointId,
            decision,
          }),
        );
      } else {
        setPrepared(await prepareCatechismReopen(info, session, investigation));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not prepare /v2 Catechism command.");
    }
  }

  return (
    <details className="rc-stack" aria-label="Catechism prepared-command review">
      <summary>Catechism /v2 prepared-command review (5 actions)</summary>
      <p className="rc-muted">
        Prepares exact <code>schema_version: 2</code> canonical JSON envelopes bound to head{" "}
        <code>{info.head.slice(0, 16)}…</code> (<code>dispatchAuthorized: false</code>).
      </p>
      <div className="rc-controls" role="tablist" aria-label="Catechism actions">
        {(Object.keys(ACTION_TITLES) as CatechismActionKind[]).map(kind => (
          <button
            key={kind}
            type="button"
            disabled={busy}
            aria-pressed={selected === kind}
            onClick={() => {
              setSelected(kind);
              setPrepared(null);
              setError("");
            }}>
            {ACTION_TITLES[kind]}
          </button>
        ))}
      </div>

      {selected === "investigate" && (
        <div className="rc-preparation-fields">
          <label htmlFor="rc-cat-inv-id">New investigation ID</label>
          <input
            id="rc-cat-inv-id"
            value={newInvestigationId}
            disabled={busy}
            onChange={e => setNewInvestigationId(e.target.value)}
          />
          <label htmlFor="rc-cat-question">Hypothesis / question</label>
          <textarea
            id="rc-cat-question"
            rows={2}
            value={question}
            disabled={busy}
            onChange={e => setQuestion(e.target.value)}
          />
        </div>
      )}

      {selected === "run_check" && (
        <div className="rc-preparation-fields">
          <label htmlFor="rc-cat-ckpt">Checkpoint ID</label>
          <input id="rc-cat-ckpt" value={checkpointId} disabled={busy} onChange={e => setCheckpointId(e.target.value)} />
          <label htmlFor="rc-cat-profile">Enrolled profile ID</label>
          <input id="rc-cat-profile" value={profileId} disabled={busy} onChange={e => setProfileId(e.target.value)} />
        </div>
      )}

      {selected === "teach" && (
        <div className="rc-preparation-fields">
          <label htmlFor="rc-cat-parent">Parent checkpoint ID</label>
          <input id="rc-cat-parent" value={checkpointId} disabled={busy} onChange={e => setCheckpointId(e.target.value)} />
          <label htmlFor="rc-cat-child">Child checkpoint ID</label>
          <input
            id="rc-cat-child"
            value={childCheckpointId}
            disabled={busy}
            onChange={e => setChildCheckpointId(e.target.value)}
          />
          <label htmlFor="rc-cat-updates">Integer updates (1–10,000)</label>
          <input id="rc-cat-updates" inputMode="numeric" value={updates} disabled={busy} onChange={e => setUpdates(e.target.value)} />
          <label htmlFor="rc-cat-lr">Learning rate (micro-units; blank for default train)</label>
          <input id="rc-cat-lr" inputMode="numeric" value={lrMicros} disabled={busy} onChange={e => setLrMicros(e.target.value)} />
        </div>
      )}

      {selected === "adopt_child" && (
        <div className="rc-preparation-fields">
          <label htmlFor="rc-cat-adopt-parent">Parent checkpoint ID</label>
          <input
            id="rc-cat-adopt-parent"
            value={checkpointId}
            disabled={busy}
            onChange={e => setCheckpointId(e.target.value)}
          />
          <label htmlFor="rc-cat-adopt-child">Candidate child ID</label>
          <input
            id="rc-cat-adopt-child"
            value={childCheckpointId}
            disabled={busy}
            onChange={e => setChildCheckpointId(e.target.value)}
          />
          <label htmlFor="rc-cat-decision">Lineage decision</label>
          <select
            id="rc-cat-decision"
            value={decision}
            disabled={busy}
            onChange={e => setDecision(e.target.value as "adopted" | "rejected")}>
            <option value="adopted">Adopt child</option>
            <option value="rejected">Reject child (re-fork from parent)</option>
          </select>
        </div>
      )}

      {selected === "reopen" && (
        <p className="rc-muted">
          Prepares <code>session.set_focus</code> to <code>{investigation.id}</code> paired with scoped return read{" "}
          <code>{`/v2/sessions/${session.id}/investigations/${investigation.id}/return`}</code>.
        </p>
      )}

      <div className="rc-controls">
        <button type="button" disabled={busy} onClick={() => void prepare()}>
          Prepare /v2 command review
        </button>
      </div>

      {error && <p role="alert">{error}</p>}

      {prepared && (
        <div className="rc-saved-context" aria-label="Prepared /v2 command packet">
          <p className="rc-unsent" role="status">
            Prepared {prepared.action} · route <code>{prepared.route}</code> · dispatchAuthorized:{" "}
            <code>{String(prepared.dispatchAuthorized)}</code>
          </p>
          <dl>
            <dt>Command ID</dt>
            <dd>
              <code>{prepared.envelope.command_id}</code>
            </dd>
            <dt>Request SHA-256</dt>
            <dd>
              <code>{prepared.requestHash}</code>
            </dd>
            <dt>Canonical UTF-8 bytes</dt>
            <dd>{prepared.requestBytes.toLocaleString()}</dd>
            {prepared.returnReadPath && (
              <>
                <dt>Scoped return read</dt>
                <dd>
                  <code>{prepared.returnReadPath}</code>
                </dd>
              </>
            )}
          </dl>
          <pre className="rc-message-body">{prepared.requestJson}</pre>
        </div>
      )}
    </details>
  );
}
