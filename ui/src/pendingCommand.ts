import { prepareCommand, type CommandEnvelope } from "./commands.ts";
import { isObject } from "./model.ts";
import { ownerScopedCommand, validAdmissionSource, validAdmissionReceipt, type AdmissionSource } from "./ownerAdmission.ts";
import { selectionCommand, validSelectionReceipt } from "./futureContextSelection.ts";

type Storage = Pick<globalThis.Storage, "getItem" | "setItem" | "removeItem">;
const HTTP_BYTES = 1024 * 1024;
const STORAGE_BYTES = HTTP_BYTES + 4096;
const byteLength = (text: string) => new TextEncoder().encode(text).byteLength;
export type PendingCommand = Readonly<{
  schema_version: 1 | 2;
  coordinator: string;
  command: CommandEnvelope;
  human_session_id?: string;
  admission_source?: AdmissionSource;
}>;

// Storage is not a cross-tab mutex or an authority boundary. A caller must hold
// its browser lock while staging/sending/reconciling. Never store a bearer token.
export class PendingCommandStore {
  readonly key: string;
  readonly storage: Storage;
  readonly coordinator: string;
  constructor(storage: Storage, coordinator: string) {
    this.storage = storage;
    this.coordinator = coordinator;
    if (!/^[a-f0-9]{64}$/.test(coordinator)) throw new Error("Verified coordinator identity required.");
    this.key = `research-lab.pending-command.v1:${coordinator}`;
  }

  read(): PendingCommand | null {
    const raw = this.storage.getItem(this.key);
    if (raw === null) return null;
    if (raw.length > STORAGE_BYTES || byteLength(raw) > STORAGE_BYTES)
      throw new Error("Pending command is too large; do not replace it.");
    const value: unknown = JSON.parse(raw);
    if (!isObject(value) || !(value.schema_version === 1
      ? ["command,coordinator,schema_version", "command,coordinator,human_session_id,schema_version"].includes(Object.keys(value).sort().join())
      : value.schema_version === 2 && Object.keys(value).sort().join() === "admission_source,command,coordinator,human_session_id,schema_version")
      || value.coordinator !== this.coordinator || !isObject(value.command))
      throw new Error("Pending command cannot be verified; do not replace it.");
    const c = value.command;
    if (Object.keys(c).sort().join() !== "command_id,expected_head,payload,type"
      || typeof c.command_id !== "string" || !c.command_id.trim() || c.command_id.length > 200
      || typeof c.type !== "string" || typeof c.expected_head !== "string" || !isObject(c.payload))
      throw new Error("Invalid saved command; do not replace it.");
    const command = prepareCommand(c.type as CommandEnvelope["type"], c.payload, c.expected_head, c.command_id);
    const admission = command.type === "lab_enqueue";
    if (admission !== (value.schema_version === 2) || admission && !validAdmissionSource(value.admission_source))
      throw new Error("Saved admission source cannot be verified; do not replace it.");
    const human = ownerScopedCommand(command.type);
    if (human ? typeof value.human_session_id !== "string" || !value.human_session_id.trim() || value.human_session_id.length > 200
      : value.human_session_id !== undefined)
      throw new Error("Saved owner command session cannot be verified; do not replace it.");
    if (byteLength(JSON.stringify(command)) > HTTP_BYTES)
      throw new Error("Saved command exceeds HTTP byte bound; operator reconciliation required.");
    return Object.freeze({ schema_version: admission ? 2 : 1, coordinator: this.coordinator, command,
      ...(human ? { human_session_id: value.human_session_id as string } : {}),
      ...(admission ? {admission_source: Object.freeze({...value.admission_source as AdmissionSource})} : {}) });
  }

  stage(command: CommandEnvelope, humanSessionId?: string, admissionSource?: AdmissionSource): PendingCommand {
    if (this.read() !== null) throw new Error("Reconcile the saved command before another send.");
    if (byteLength(JSON.stringify(command)) > HTTP_BYTES)
      throw new Error("Command exceeds HTTP byte bound; nothing was sent.");
    if (ownerScopedCommand(command.type) && (!humanSessionId || !humanSessionId.trim() || humanSessionId.length > 200))
      throw new Error("Configured owner session required before retaining a command.");
    if (command.type === "lab_enqueue" && !validAdmissionSource(admissionSource))
      throw new Error("Verified original message branch and identity required before admission.");
    const value = { schema_version: command.type === "lab_enqueue" ? 2 : 1, coordinator: this.coordinator, command,
      ...(ownerScopedCommand(command.type) ? { human_session_id: humanSessionId } : {}),
      ...(command.type === "lab_enqueue" ? {admission_source: admissionSource} : {}) };
    const raw = JSON.stringify(value);
    if (byteLength(raw) > STORAGE_BYTES) throw new Error("Pending command exceeds storage byte bound.");
    this.storage.setItem(this.key, raw); // A storage failure must stop the caller before fetch.
    const retained = this.read();
    if (this.storage.getItem(this.key) !== raw || retained === null)
      throw new Error("Pending command storage changed; do not send.");
    return retained;
  }

  clearCommitted(commandId: string, committed: unknown): void {
    const retained = this.read();
    if (!retained || retained.command.type === "lab_enqueue" || selectionCommand(retained.command.type) ||
      retained.command.command_id !== commandId || !isObject(committed)
      || committed.command_id !== commandId || committed.coordinator_id !== this.coordinator
      || committed.status !== "committed"
      || committed.read_only !== true || committed.resend_authorized !== false
      || typeof committed.committed_head !== "string" || !/^[a-f0-9]{64}$/.test(committed.committed_head)
      || typeof committed.request_hash !== "string" || !/^[a-f0-9]{64}$/.test(committed.request_hash))
      throw new Error("Exact authenticated committed receipt required; keep pending command.");
    // Caller must bind the authenticated response to this exact saved envelope
    // and coordinator. This shape check alone does not attest the response.
    this.storage.removeItem(this.key);
    if (this.storage.getItem(this.key) !== null) throw new Error("Pending command remains stored.");
  }

  async clearSelectionCommitted(receipt: unknown): Promise<void> {
    const raw = this.storage.getItem(this.key), retained = this.read();
    if (!retained || !retained.human_session_id || !selectionCommand(retained.command.type) ||
        !isObject(receipt) || receipt.status !== "committed" ||
        !await validSelectionReceipt(receipt, retained.command, retained.human_session_id, this.coordinator) ||
        this.storage.getItem(this.key) !== raw)
      throw new Error("Exact coordinator, owner and selection envelope receipt required; keep pending command.");
    this.storage.removeItem(this.key);
    if (this.storage.getItem(this.key) !== null) throw new Error("Pending command remains stored.");
  }

  async clearAdmissionCompleted(receipt: unknown): Promise<void> {
    const raw = this.storage.getItem(this.key), retained = this.read();
    if (!retained || !retained.human_session_id || !retained.admission_source ||
        !isObject(receipt) || receipt.status !== "completed" ||
        !await validAdmissionReceipt(receipt, retained.command, this.coordinator, retained.human_session_id, retained.admission_source) ||
        this.storage.getItem(this.key) !== raw)
      throw new Error("Exact original completed admission journal required; keep pending command.");
    this.storage.removeItem(this.key);
    if (this.storage.getItem(this.key) !== null) throw new Error("Pending command remains stored.");
  }
}
