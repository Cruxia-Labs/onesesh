/** 2104 exact writer-result successor; frozen2093 helpers/protocol are reused.
 * The command/storage/lock/uncertainty state machine below is byte-equivalent
 * to2093 apart from its class name. Only its local receipt validator differs.
 */
import { COMMAND, pendingRevision, revisionArgs, validRevisionReceipt as legacyReceipt,
  type Exclusive, type PendingRevision, type RevisionSupport } from "./scientificRevision2093.ts";
export { COMMAND, CAPABILITY, RECEIPT, pendingRevision, revisionArgs, revisionSupport, sha } from "./scientificRevision2093.ts";
export type { Exclusive, PendingRevision, RevisionArgs, RevisionSupport } from "./scientificRevision2093.ts";
type ObjectValue = Record<string, unknown>;
type Storage = Pick<globalThis.Storage, "getItem" | "setItem" | "removeItem">;
const object = (v: unknown): v is ObjectValue => typeof v === "object" && v !== null && !Array.isArray(v);
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_.:/-]{1,120}$/.test(v);
function fail(): never { throw new Error("Revision identity is unsupported or changed; retain the saved command and do not resend."); }
const RESULT_FIELDS = ["record_id", "reassessment_ids", "source_interpretation_record_id", "authorship",
  "claim_validation", "dispatch_authorized", "automatic_retry", "head"];
const recordId = (v: unknown): v is string => typeof v === "string" && /^record_[a-f0-9]{32}$/.test(v);

/** Headers, request identity and flags retain2093 semantics. A committed result
 * must additionally be the original writer's exact eight fields. Its sorted
 * unique reassessment list can legitimately be empty and has NO count cap.
 */
export async function validRevisionReceipt(value: unknown, p: PendingRevision): Promise<boolean> {
  if (!await legacyReceipt(value, p) || !object(value)) return false;
  if (value.status === "not_observed") return true;
  const result = value.result;
  if (!object(result) || Object.keys(result).sort().join() !== [...RESULT_FIELDS].sort().join() ||
      !recordId(result.record_id) || !Array.isArray(result.reassessment_ids)) return false;
  return result.reassessment_ids.every((item: unknown, index: number, rows: unknown[]) =>
    recordId(item) && (index === 0 || typeof rows[index - 1] === "string" && String(rows[index - 1]) < item));
}

export class ScientificRevisionClient2104 {
  readonly key: string;
  readonly storage: Storage;
  readonly exclusive: Exclusive;
  private selected: RevisionSupport;
  private attempted?: PendingRevision;
  constructor(storage: Storage, support: RevisionSupport, exclusive: Exclusive) {
    this.storage = storage; this.selected = Object.freeze({...support}); this.exclusive = exclusive;
    this.key = "research-lab.pending-command.v1:" + support.coordinator_id;
  }
  get support(): RevisionSupport { return this.selected; }
  select(support: RevisionSupport): void {
    if (support.coordinator_id !== this.support.coordinator_id || support.human_session_id !== this.support.human_session_id) fail();
    this.selected = Object.freeze({...support});
  }
  pending(): PendingRevision | null {
    const raw = this.storage.getItem(this.key);
    if (raw === null) return this.attempted ? pendingRevision(this.attempted) : null;
    if (new TextEncoder().encode(raw).length > 32768) fail();
    const p = pendingRevision(JSON.parse(raw));
    if (p.coordinator !== this.support.coordinator_id || p.human_session_id !== this.support.human_session_id) fail();
    if (this.attempted && JSON.stringify(p) !== JSON.stringify(this.attempted)) fail();
    return p;
  }
  prepare(args: unknown, commandId = crypto.randomUUID()): PendingRevision {
    if (!id(commandId) || this.pending() !== null) fail();
    return pendingRevision({schema: "scientific-revision-pending/2093", coordinator: this.support.coordinator_id,
      human_session_id: this.support.human_session_id, configuration_sha256: this.support.configuration_sha256,
      release_id: this.support.release_id, release_sha256: this.support.release_sha256,
      command: {command_id: commandId, expected_head: this.support.head, type: COMMAND, payload: {arguments: revisionArgs(args)}}});
  }
  private async request(path: string, p: PendingRevision, bearer: string, director: string): Promise<unknown> {
    if (!bearer.trim() || !director.trim()) throw new Error("Enter both private credentials in memory; neither is retained.");
    const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 30000);
    try {
      const r = await fetch(path, {method: "POST", cache: "no-store", credentials: "omit", redirect: "error", signal: controller.signal,
        headers: {Authorization: "Bearer " + bearer, "Content-Type": "application/json", "X-Lab-Command": "1", Accept: "application/json"},
        body: JSON.stringify({...p.command, payload: {...p.command.payload, director_token: director}})});
      if (!r.ok) throw new Error("Revision response unavailable; retain uncertainty and check only its receipt.");
      return await r.json();
    } finally { clearTimeout(timer); }
  }
  private async observe(p: PendingRevision, bearer: string, director: string): Promise<ObjectValue> {
    let raw = this.storage.getItem(this.key);
    if (JSON.stringify(this.pending()) !== JSON.stringify(p)) fail();
    if (raw === null) {
      // A live client remembers uncertainty even if another tab clears storage.
      // Restore ONLY that exact credential-free intent for a receipt query.
      if (!this.attempted || JSON.stringify(this.attempted) !== JSON.stringify(p)) fail();
      raw = JSON.stringify(p); this.storage.setItem(this.key, raw);
      if (this.storage.getItem(this.key) !== raw) fail();
    }
    this.attempted = p;
    const receipt = await this.request("/api/command-receipts", p, bearer, director);
    if (!await validRevisionReceipt(receipt, p) || !object(receipt) || this.storage.getItem(this.key) !== raw) fail();
    if (receipt.status === "committed") {
      this.storage.removeItem(this.key);
      if (this.storage.getItem(this.key) !== null) fail();
      this.attempted = undefined;
    }
    return receipt;
  }
  async send(reviewed: PendingRevision, currentHead: string, bearer: string, director: string): Promise<ObjectValue> {
    return this.exclusive(this.key, async () => {
      // Credential checks precede durable intent; credentials are never written.
      if (!bearer.trim() || !director.trim()) throw new Error("Enter both private credentials before sending.");
      const p = pendingRevision(reviewed);
      if (this.attempted || this.storage.getItem(this.key) !== null || p.coordinator !== this.support.coordinator_id ||
        p.human_session_id !== this.support.human_session_id || p.configuration_sha256 !== this.support.configuration_sha256 ||
        p.release_id !== this.support.release_id || p.release_sha256 !== this.support.release_sha256 ||
        p.command.expected_head !== currentHead || currentHead !== this.support.head) fail();
      const raw = JSON.stringify(p);
      this.attempted = p;
      this.storage.setItem(this.key, raw);
      if (this.storage.getItem(this.key) !== raw) fail();
      await this.request("/api/commands", p, bearer, director); // ONE send; even a rejection remains uncertain.
      return this.observe(p, bearer, director);
    });
  }
  async reconcile(bearer: string, director: string): Promise<ObjectValue> {
    return this.exclusive(this.key, async () => {
      const p = this.pending();
      if (p === null) throw new Error("No saved revision command is available; absence authorizes no resend.");
      return this.observe(p, bearer, director); // Never /api/commands after reload/loss.
    });
  }
}

