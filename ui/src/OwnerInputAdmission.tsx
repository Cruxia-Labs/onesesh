import type { ContinuityState } from "./ownerContinuity.ts";
import { admissionAvailability, admissionCandidate } from "./ownerAdmission.ts";

/** Explicit local admission only. Focus is intentionally not an input. */
export function OwnerInputAdmission({snapshot, continuity, labels, disabled, onReview}: {
  snapshot: unknown; continuity: ContinuityState; labels: Record<string, string>;
  disabled: boolean; onReview: (messageId: string) => void;
}) {
  const availability = admissionAvailability(snapshot, continuity);
  const candidates = continuity.phase === "ready" ? continuity.value.inputs.filter(admissionCandidate) : [];
  return <section className="command-workbench" aria-labelledby="input-admission-heading">
    <h2 id="input-admission-heading">Admit stored input</h2>
    <p className="onesesh-note">Storage is not inbox admission or model delivery. Admission keeps the message’s original investigation;
      your current focus does not reroute it. It does not prepare a request, dispatch work or acknowledge a response.</p>
    {disabled && <p>Resolve or review the current command in the <a href="#lab-command-workbench">command workbench</a> before another admission.</p>}
    {availability !== "available" ? <p role={availability === "conflicting" ? "alert" : undefined}>
      {availability === "conflicting" ? "Admission support conflicts with this owner snapshot. Refresh; nothing can be sent."
        : "Stored-message admission is unavailable on this service. Read-only custody support is not command support."}</p>
      : candidates.length === 0 ? <p>No verified branch-associated, unadmitted messages in this snapshot.</p>
        : <ul>{candidates.map((input) => <li key={input.message_id}>
          <span>Message {input.ordinal} · {labels[input.branch_id!] ?? input.branch_id} · <code>{input.message_id}</code></span>{" "}
          <button type="button" disabled={disabled} onClick={() => onReview(input.message_id)}>
            Review admission for message {input.ordinal}
          </button>
        </li>)}</ul>}
  </section>;
}
