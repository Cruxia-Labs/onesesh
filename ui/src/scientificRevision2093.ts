/** 2093 director-only publication. Credentials NEVER enter the durable record.
 * The existing App shares this key/lock. It refuses this unfamiliar pending
 * schema, so it cannot overwrite/reissue it; this client likewise refuses any
 * ordinary pending command. Reload permits receipt checks only, never resend.
 */
export const COMMAND = "scientific_revision_publish";
export const CAPABILITY = "onesesh-scientific-revision-mount/1";
export const RECEIPT = "onesesh-scientific-revision-receipt/1";
type ObjectValue = Record<string, unknown>;
type Storage = Pick<globalThis.Storage, "getItem" | "setItem" | "removeItem">;
export type Exclusive = <T>(name: string, action: () => Promise<T>) => Promise<T>;
export type RevisionArgs = {
  session_id: string; expected_version: number; interpretation_record_id: string; revises: string;
  dependencies: string[]; grant_ids: string[]; require_complete_outputs: boolean;
};
export type RevisionSupport = {
  coordinator_id: string; human_session_id: string; head: string;
  configuration_sha256: string; release_id: string; release_sha256: string;
};
export type PendingRevision = {
  schema: "scientific-revision-pending/2093"; coordinator: string; human_session_id: string;
  configuration_sha256: string; release_id: string; release_sha256: string;
  command: {command_id: string; expected_head: string; type: typeof COMMAND; payload: {arguments: RevisionArgs}};
};
const object = (v: unknown): v is ObjectValue => typeof v === "object" && v !== null && !Array.isArray(v);
const hash = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
// Deliberately bounded ASCII UI subset of the server's UTF-8 identity grammar.
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_.:/-]{1,120}$/.test(v);
const keys = (v: ObjectValue, names: string[]) => Object.keys(v).sort().join() === [...names].sort().join();
function fail(): never { throw new Error("Revision identity is unsupported or changed; retain the saved command and do not resend."); }
const canonical = (v: unknown): string => {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (object(v)) return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
  const encoded = JSON.stringify(v);
  if (encoded === undefined) fail();
  return encoded;
};
export async function sha(v: unknown): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(v)))),
    x => x.toString(16).padStart(2, "0")).join("");
}

export function revisionArgs(value: unknown): RevisionArgs {
  if (!object(value) || !keys(value, ["session_id", "expected_version", "interpretation_record_id", "revises",
    "dependencies", "grant_ids", "require_complete_outputs"]) || !id(value.session_id) || !id(value.interpretation_record_id) ||
    !id(value.revises) || value.revises === value.interpretation_record_id ||
    typeof value.expected_version !== "number" || !Number.isSafeInteger(value.expected_version) ||
    value.expected_version < 1 || value.expected_version > 100000 || typeof value.require_complete_outputs !== "boolean") fail();
  for (const [name, lower, upper] of [["dependencies", 0, 31], ["grant_ids", 1, 8]] as const) {
    const rows = value[name];
    if (!Array.isArray(rows) || rows.length < lower || rows.length > upper || !rows.every(id) ||
      new Set(rows).size !== rows.length || rows.join("\n") !== [...rows].sort().join("\n")) fail();
  }
  return JSON.parse(JSON.stringify(value)) as RevisionArgs;
}

export function revisionSupport(value: unknown): RevisionSupport {
  if (!object(value) || value.read_only !== true || !hash(value.coordinator_id) || !hash(value.head) ||
      !id(value.configured_human_session_id) || !object(value.supported_scientific_revision)) fail();
  const c = value.supported_scientific_revision;
  if (!keys(c, ["schema", "command", "receipt_schema", "coordinator_id", "human_session_id", "head", "release_id",
    "release_sha256", "configuration_sha256", "director_authentication_required", "eligibility", "dispatch_authorized", "automatic_retry"]) ||
    c.schema !== CAPABILITY || c.command !== COMMAND || c.receipt_schema !== RECEIPT || c.coordinator_id !== value.coordinator_id ||
    c.human_session_id !== value.configured_human_session_id || c.head !== value.head || !id(c.release_id) ||
    !hash(c.release_sha256) || !hash(c.configuration_sha256) || c.director_authentication_required !== true ||
    c.eligibility !== "revalidated_at_publication" || c.dispatch_authorized !== false || c.automatic_retry !== false) fail();
  return {coordinator_id: value.coordinator_id, human_session_id: value.configured_human_session_id,
    head: value.head, configuration_sha256: c.configuration_sha256, release_id: c.release_id, release_sha256: c.release_sha256};
}

export function pendingRevision(value: unknown): PendingRevision {
  if (!object(value) || !keys(value, ["schema", "coordinator", "human_session_id", "configuration_sha256", "release_id", "release_sha256", "command"]) ||
      value.schema !== "scientific-revision-pending/2093" || !hash(value.coordinator) || !id(value.human_session_id) ||
      !hash(value.configuration_sha256) || !id(value.release_id) || !hash(value.release_sha256) || !object(value.command)) fail();
  const c = value.command;
  if (!keys(c, ["command_id", "expected_head", "type", "payload"]) || !id(c.command_id) || !hash(c.expected_head) ||
      c.type !== COMMAND || !object(c.payload) || !keys(c.payload, ["arguments"])) fail();
  revisionArgs(c.payload.arguments);
  // Exact schema rules exclude credential fields at every retained boundary.
  return JSON.parse(JSON.stringify(value)) as PendingRevision;
}

export async function validRevisionReceipt(value: unknown, p: PendingRevision): Promise<boolean> {
  if (!object(value) || !keys(value, ["schema", "coordinator_id", "human_session_id", "command_id", "command_type",
    "arguments_sha256", "request_identity_sha256", "release_id", "release_sha256", "configuration_sha256", "status",
    "request_hash", "result", "committed_head", "observed_head", "historical_receipt", "current_scientific_usability", "read_only", "resend_authorized"]) ||
    value.schema !== RECEIPT || value.coordinator_id !== p.coordinator || value.human_session_id !== p.human_session_id ||
    value.command_id !== p.command.command_id || value.command_type !== COMMAND || value.release_id !== p.release_id ||
    value.release_sha256 !== p.release_sha256 || value.configuration_sha256 !== p.configuration_sha256 ||
    !hash(value.observed_head) || value.historical_receipt !== true || value.current_scientific_usability !== null ||
    value.read_only !== true || value.resend_authorized !== false ||
    value.arguments_sha256 !== await sha(p.command.payload.arguments) || value.request_identity_sha256 !== await sha({
      schema: "scientific-revision-request/1", arguments: p.command.payload.arguments,
      configuration_sha256: p.configuration_sha256, release_id: p.release_id, release_sha256: p.release_sha256})) return false;
  if (value.status === "not_observed") return value.request_hash === null && value.result === null && value.committed_head === null;
  if (value.status !== "committed" || !hash(value.request_hash) || !hash(value.committed_head) || !object(value.result)) return false;
  return value.result.head === value.committed_head && id(value.result.record_id) &&
    value.result.source_interpretation_record_id === p.command.payload.arguments.interpretation_record_id &&
    value.result.authorship === "coordinator_linked_revision_of_owned_investigator_interpretation" &&
    value.result.claim_validation === "provisional_interpretation_not_independently_verified" &&
    value.result.dispatch_authorized === false && value.result.automatic_retry === false;
}

export class ScientificRevisionClient2093 {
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
    const identity = JSON.stringify(p);
    if (this.attempted && JSON.stringify(this.attempted) !== identity) fail();
    let ownsSlot = false;
    if (raw !== null) {
      if (new TextEncoder().encode(raw).length <= 32768) {
        try { ownsSlot = JSON.stringify(pendingRevision(JSON.parse(raw))) === identity; }
        catch { /* Another command may occupy the shared inbox. Leave its bytes alone. */ }
      }
      if (!ownsSlot && !this.attempted) fail();
    }
    if (raw === null) {
      // A live client remembers uncertainty even if another tab clears storage.
      // Restore ONLY that exact credential-free intent for a receipt query.
      if (!this.attempted) fail();
      raw = identity; this.storage.setItem(this.key, raw);
      if (this.storage.getItem(this.key) !== raw) fail();
      ownsSlot = true;
    }
    this.attempted = p;
    const receipt = await this.request("/api/command-receipts", p, bearer, director);
    if (!await validRevisionReceipt(receipt, p) || !object(receipt) || this.storage.getItem(this.key) !== raw) fail();
    if (receipt.status === "committed") {
      if (ownsSlot) {
        this.storage.removeItem(this.key);
        if (this.storage.getItem(this.key) !== null) fail();
      }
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
      const p = this.attempted ?? this.pending();
      if (p === null) throw new Error("No saved revision command is available; absence authorizes no resend.");
      return this.observe(p, bearer, director); // Never /api/commands after reload/loss.
    });
  }
}
