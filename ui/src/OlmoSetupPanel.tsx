import {useState} from "react";
import {exactNanoUsd} from "./episodeProgress.ts";
import {type OlmoSetupProgress} from "./olmoSetupProgress.ts";
import {type PreparationRunner} from "./RustConversationPreparation.tsx";
import {type ConversationInfo} from "./rustConversation.ts";
import {ConversationHttpError} from "./rustConversationApi.ts";

const stepLabels = {create_assets: "Create model storage", create_scratch: "Create scratch storage",
  create_publication: "Create checkpoint storage", seed_assets: "Upload model files",
  prepare: "Prepare worker directories", verify: "Verify worker directories"};
const actionLabels = {not_started: "No attempt recorded", consumed: "Claim consumed; outcome pending",
  unresolved: "Unresolved", observed: "Result observed"};
const obligationLabels = {storage: "Storage", prepare: "Directory preparation", verify: "Directory verification",
  prepare_recovery: "Directory preparation recovery", mount_layout: "Mount layout check",
  corrected_scratch: "Scratch volume marker", corrected_publication: "Checkpoint volume marker",
  corrected_prepare: "Corrected directory preparation", corrected_verify: "Corrected directory verification",
  paired_volume: "Disposable volume mount check", public_workspace_prepare: "Public mount directory preparation",
  public_workspace_verify: "Public mount directory verification", marker_metadata: "Scratch and checkpoint marker inspection",
  bound_workspace_prepare: "Protect markers and prepare directories", bound_workspace_verify: "Fresh worker directory verification"};
const verificationLabels = {original: "Original observation", recovery: "Recovery observation",
  corrected_workspace: "Verified by corrected workspace check", public_workspace: "Public mount workspace check",
  bound_workspace: "Protected marker and directory check"};
const statusLabels = {queued: "Queued", dispatching: "Dispatching", running: "Running", uncertain: "Uncertain",
  completed: "Completed", failed: "Failed", refused: "Refused", cancelled_unsent: "Cancelled before send"};

export function OlmoSetupSnapshot({snapshot}: {snapshot: OlmoSetupProgress}) {
  const {setup} = snapshot;
  return <>
    <p className="rc-muted">Ledger event {snapshot.sequence} · {snapshot.paused === null ? "Lab pause state unknown" : snapshot.paused ? "Lab paused" : "Lab pause off"}</p>
    {setup ? <>
      <h3>{setup.verifiedSteps} of {setup.totalSteps} setup steps verified</h3>
      <div className="rc-setup-table"><table><caption>Storage and worker setup</caption>
        <thead><tr><th scope="col">Step</th><th scope="col">Original attempt</th><th scope="col">Recovery attempt</th><th scope="col">Verified by</th></tr></thead>
        <tbody>{setup.steps.map(row => <tr key={row.step}><th scope="row">{stepLabels[row.step]}</th>
          <td>{actionLabels[row.original]}</td><td>{row.recovery === null ? "None recorded" : actionLabels[row.recovery]}</td>
          <td>{row.verifiedVia === null ? "Unverified" : verificationLabels[row.verifiedVia]}</td>
        </tr>)}</tbody>
      </table></div>
      <div className="rc-setup-table"><table><caption>Setup obligations</caption>
        <thead><tr><th scope="col">Operation</th><th scope="col">Status</th><th scope="col">Funds held</th><th scope="col">Settled spend</th></tr></thead>
        <tbody>{setup.obligations.map(row => <tr key={row.role}><th scope="row">{obligationLabels[row.role]}</th>
          <td>{statusLabels[row.status]}{row.needsReconciliation && <small>Reconciliation required</small>}</td>
          <td>{exactNanoUsd(row.held)}</td><td>{exactNanoUsd(row.settled)}</td>
        </tr>)}</tbody>
      </table></div>
      <p className="rc-muted">These amounts cover recorded setup operations. GPU execution, checkpoint restoration and provider billing need separate records.</p>
    </> : <p>No OLMo setup record is visible in this lab.</p>}
  </>;
}

type ReadState = {kind: "ready"; snapshot: OlmoSetupProgress} | {kind: "message"; message: string};
export function OlmoSetupPanel({info, busy, run}: {info: ConversationInfo; busy: boolean; run: PreparationRunner}) {
  const [state, setState] = useState<ReadState | null>(null);
  function refresh() {
    if (busy) return;
    setState(null);
    void run(async (client, signal): Promise<ReadState> => {
      try {
        const snapshot = await client.readOlmoSetupProgress(info, signal);
        return snapshot ? {kind: "ready", snapshot} : {kind: "message", message: "This lab does not provide the OLMo setup view."};
      } catch (error) {
        signal.throwIfAborted();
        const denied = error instanceof ConversationHttpError && (error.status === 401 || error.status === 403);
        return {kind: "message", message: denied
          ? "Setup access was denied. Reconnect with an authorized token."
          : "The lab could not verify one setup snapshot. Refresh or reconnect to check progress and holds."};
      }
    }, setState);
  }
  return <details className="rc-olmo-setup"><summary>OLMo setup</summary>
    <button type="button" onClick={refresh} disabled={busy}>{state ? "Refresh OLMo setup" : "Read OLMo setup"}</button>
    {state?.kind === "ready" && <OlmoSetupSnapshot snapshot={state.snapshot}/>}
    {state?.kind === "message" && <p role="status">{state.message}</p>}
  </details>;
}
