import { CommandLedger, type CommandState } from "./commands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";
import { isObject } from "./model.ts";
import { ownerScopedCommand, validAdmissionReceipt, type AdmissionSource } from "./ownerAdmission.ts";
import { selectionCommand, validSelectionReceipt } from "./futureContextSelection.ts";

export type Exclusive = <T>(name: string, action: () => Promise<T>) => Promise<T>;
export class DurableCommands {
  humanSessionId?: string;
  admissionSource?: AdmissionSource;
  private retainedHumanSessionId?: string;
  private retainedAdmissionSource?: AdmissionSource;
  readonly ledger: CommandLedger;
  readonly store: PendingCommandStore;
  readonly exclusive: Exclusive;
  constructor(ledger: CommandLedger, store: PendingCommandStore, exclusive: Exclusive) {
    this.ledger = ledger; this.store = store; this.exclusive = exclusive;
  }

  restore(): CommandState {
    const retained = this.store.read();
    if (retained) this.retainedHumanSessionId = retained.human_session_id;
    if (retained) this.retainedAdmissionSource = retained.admission_source;
    if (retained) this.admissionSource = retained.admission_source;
    if (retained) this.ledger.state = { phase: "uncertain", command: retained.command,
      message: "A saved command may have committed. Check its receipt; do not resend it." };
    if (retained?.human_session_id && retained.human_session_id !== this.humanSessionId)
      throw new Error("Reconnect to the original owner session to reconcile its saved command.");
    if (!retained && this.ledger.state.phase === "uncertain" && ownerScopedCommand(this.ledger.state.command.type) &&
        (!this.retainedHumanSessionId || this.retainedHumanSessionId !== this.humanSessionId))
      throw new Error("Reconnect to the original owner session to reconcile its saved command.");
    return this.ledger.state;
  }

  async send(token: string, currentHead: string): Promise<CommandState> {
    return this.exclusive(this.store.key, async () => {
      const retained = this.store.read();
      if (retained) return this.restore();
      const state = this.ledger.state;
      if (state.phase !== "review" || !token.trim() || state.command.expected_head !== currentHead)
        throw new Error("Connect and review an unsent command at the current snapshot before sending.");
      this.store.stage(state.command, this.humanSessionId, this.admissionSource);
      this.retainedHumanSessionId = ownerScopedCommand(state.command.type) ? this.humanSessionId : undefined;
      this.retainedAdmissionSource = state.command.type === "lab_enqueue" ? this.admissionSource : undefined;
      // Persist before any network request. Any unexpected error leaves the
      // original envelope in storage and reload restores it as uncertain.
      await this.ledger.send(token, currentHead, 30_000, this.humanSessionId);
      if (this.ledger.state.phase === "acknowledged") return this.reconcileOwned(token);
      // Even explicit refusals remain retained in this first version. No
      // assumption of absence, deletion or replacement is built into recovery.
      const selectionRefusal = selectionCommand(state.command.type) && this.ledger.state.phase === "rejected"
        ? `${this.ledger.state.message} ` : "";
      this.ledger.state = { phase: "uncertain", command: state.command,
        message: selectionRefusal + "The saved command needs a receipt check or operator reconciliation before another send." };
      return this.ledger.state;
    });
  }

  async reconcile(token: string): Promise<CommandState> {
    return this.exclusive(this.store.key, () => this.reconcileOwned(token));
  }

  private async reconcileOwned(token: string): Promise<CommandState> {
    if (!token.trim()) throw new Error("Connect to the lab before checking a receipt.");
    this.restore();
    let retained = this.store.read();
    if (!retained && this.ledger.state.phase === "uncertain") {
      // Another tab may have cleared shared storage after confirmation. That
      // absence alone proves nothing to this tab. Retain its exact old envelope
      // again under the shared lock and perform ONLY the receipt query below.
      retained = this.store.stage(this.ledger.state.command, this.retainedHumanSessionId, this.retainedAdmissionSource);
    }
    if (!retained) return this.ledger.state;
    this.restore();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30_000);
    try {
      const response = await fetch("/api/command-receipts", {
        method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
        signal: controller.signal, headers: { Authorization: `Bearer ${token}`,
          "Content-Type": "application/json", "X-Lab-Command": "1", Accept: "application/json" },
        body: JSON.stringify(retained.command),
      });
      if (!response.ok) throw new Error("Receipt lookup failed; the saved command remains unresolved.");
      const value: unknown = await response.json();
      if (!isObject(value) || value.coordinator_id !== this.store.coordinator
          || value.command_id !== retained.command.command_id || value.read_only !== true
          || value.resend_authorized !== false)
        throw new Error("Receipt identity did not match the saved command and lab.");
      if (retained.command.type === "lab_enqueue") {
        if (!retained.human_session_id || !retained.admission_source ||
            !await validAdmissionReceipt(value, retained.command, this.store.coordinator, retained.human_session_id, retained.admission_source))
          throw new Error("Admission receipt does not match the saved owner, request, journal and source.");
        if (value.status !== "completed") {
          this.ledger.state = {phase: "uncertain", command: retained.command,
            message: `Original admission journal: ${String(value.status)}. No resend is authorized; a visible inbox item does not resolve this command.`};
          return this.ledger.state;
        }
        await this.store.clearAdmissionCompleted(value);
        this.ledger.state = {phase: "admitted", command: retained.command, receipt: value};
        return this.ledger.state;
      }
      if (selectionCommand(retained.command.type)) {
        if (!retained.human_session_id ||
            !await validSelectionReceipt(value, retained.command, retained.human_session_id, this.store.coordinator))
          throw new Error("Selection receipt does not match the saved coordinator, owner and complete envelope.");
        if (value.status !== "committed") return this.ledger.state;
        await this.store.clearSelectionCommitted(value);
        this.ledger.state = {phase: "committed", command: retained.command, receipt: value};
        return this.ledger.state;
      }
      if (value.status !== "committed") return this.ledger.state;
      this.store.clearCommitted(retained.command.command_id, value);
      this.ledger.state = { phase: "committed", command: retained.command, receipt: value };
      return this.ledger.state;
    } finally { clearTimeout(timeout); }
  }
}
