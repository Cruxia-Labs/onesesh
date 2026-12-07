import { isObject } from "./model.ts";
import type { JsonObject, Snapshot } from "./types.ts";
import { ADMISSION_RECEIPT, admissionIdentifier } from "./ownerAdmission.ts";
import { selectionCommand, validateSelectionPayload, selectionReceiptShape } from "./futureContextSelection.ts";

export type CommandType =
  | "create_question"
  | "create_branch"
  | "record"
  | "propose_experiment"
  | "pause"
  | "human_start"
  | "human_message"
  | "human_focus"
  | "human_accept_plan"
  | "human_mode"
  | "human_result_seen"
  | "human_context_selection"
  | "human_context_selection_apply"
  | "lab_enqueue";
export type HumanCommand = Extract<CommandType, `human_${string}`>;
export const HUMAN_MODES = ["Exploration", "Planning", "Execution"] as const;
export type HumanMode = typeof HUMAN_MODES[number];
export type CommandEnvelope = Readonly<{
  command_id: string;
  expected_head: string;
  type: CommandType;
  payload: JsonObject;
}>;
export type CommandState =
  | { phase: "idle" }
  | { phase: "review"; command: CommandEnvelope }
  | { phase: "sending"; command: CommandEnvelope }
  | { phase: "acknowledged"; command: CommandEnvelope; receipt: JsonObject }
  | { phase: "committed"; command: CommandEnvelope; receipt: JsonObject }
  | { phase: "admitted"; command: CommandEnvelope; receipt: JsonObject }
  | { phase: "rejected"; command: CommandEnvelope; message: string }
  | { phase: "uncertain"; command: CommandEnvelope; message: string };

export function commandsBlocked(state: CommandState): boolean {
  return state.phase === "sending" || state.phase === "uncertain";
}

function freeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

const numericRangeMessage =
  "The specification contains a number the console cannot preserve. Use finite values, safe integers and decimal values that round-trip unchanged.";

const humanIdentifier = (value: unknown) => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value);
const utf8 = (value: string) => !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value);
const exactKeys = (value: JsonObject, keys: string[]) => Object.keys(value).sort().join() === [...keys].sort().join();
const safeInteger = (value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;

/** Closed ModeStore plan schemas, not a release, binding or execution request. */
export function validateHumanPlan(value: unknown): asserts value is JsonObject {
  if (!isObject(value)) throw new Error("Supply an accepted-plan object.");
  validateJsonNumbers(value);
  const base = ["objective", "allowed_spec_ids", "resources", "max_reservation_nano_usd"];
  const v2 = value.schema_version === 2;
  const ids = value.allowed_spec_ids, resources = value.resources;
  if (!exactKeys(value, v2 ? [...base, "schema_version", "provider_turns"] : base) ||
      typeof value.objective !== "string" || !value.objective.trim() || !utf8(value.objective) ||
      !Array.isArray(ids) || ids.length > 256 || (!v2 && !ids.length) ||
      !ids.every((x) => typeof x === "string" && x.length > 0 && utf8(x) && (!v2 || /^[A-Za-z0-9_.:/-]{1,256}$/.test(x))) ||
      new Set(ids).size !== ids.length || !Array.isArray(resources) || !resources.length ||
      !resources.every((x) => typeof x === "string" && ["cpu", "gpu", "investigator"].includes(x)) ||
      new Set(resources).size !== resources.length || !safeInteger(value.max_reservation_nano_usd))
    throw new Error("Plan requires an objective, distinct exact specification IDs, supported resources and an exact nonnegative reservation bound.");
  if (v2) {
    const scope = value.provider_turns;
    const identifiers = ["session_id", "route_name", "policy_id", "consumer_release_id", "composition_release_id"];
    const hashes = ["scope_sha256", "policy_sha256", "consumer_release_sha256", "composition_release_sha256"];
    if (!resources.includes("investigator") || !isObject(scope) ||
        !exactKeys(scope, [...identifiers, ...hashes, "max_output_tokens", "max_turns", "max_total_reservation_nano_usd"]) ||
        !identifiers.every((key) => typeof scope[key] === "string" && /^[A-Za-z0-9_.:/-]{1,256}$/.test(scope[key] as string)) ||
        !hashes.every((key) => typeof scope[key] === "string" && /^[a-f0-9]{64}$/.test(scope[key] as string)) ||
        !safeInteger(scope.max_output_tokens, 1, 65536) || !safeInteger(scope.max_turns, 1, 1024) ||
        !safeInteger(scope.max_total_reservation_nano_usd, 1))
      throw new Error("Provider-turn bounds require the exact enrolled scope, policy and release identities, token/turn limits and total reservation. Nothing is inferred.");
  }
  if (new TextEncoder().encode(JSON.stringify(value)).length > 65536)
    throw new Error("The complete accepted plan must fit within 65,536 UTF-8 bytes.");
}

function validateJsonNumbers(value: unknown, ancestors = new WeakSet<object>()): void {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)) || Object.is(value, -0))
      throw new Error(numericRangeMessage);
    return;
  }
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value !== "object" || ancestors.has(value))
    throw new Error("The command payload must contain only acyclic JSON values.");
  ancestors.add(value);
  Object.values(value).forEach((entry) => validateJsonNumbers(entry, ancestors));
  ancestors.delete(value);
}

function decimalIdentity(token: string): string {
  const match = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(token);
  if (!match) throw new Error("Enter a valid JSON specification object.");
  const fraction = match[3] ?? "";
  let digits = (match[2] + fraction).replace(/^0+/, "");
  if (!digits) return "0";
  const trailing = /0*$/.exec(digits)![0].length;
  digits = digits.slice(0, digits.length - trailing);
  const exponent = BigInt(match[4] ?? "0") - BigInt(fraction.length) + BigInt(trailing);
  return `${match[1]}${digits}e${exponent}`;
}

function validateNumericTokens(source: string): void {
  // Match strings as complete tokens first, so digits and escaped quotes inside
  // them never become numbers. JSON.parse still validates the complete grammar.
  const tokens = /"(?:[^"\\]|\\[\s\S])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  for (const match of source.matchAll(tokens)) {
    const token = match[0];
    if (token.startsWith('"')) continue;
    const value = Number(token);
    validateJsonNumbers(value);
    if (token.length > 1024 || decimalIdentity(token) !== decimalIdentity(String(value)))
      throw new Error(numericRangeMessage);
  }
}

export function prepareCommand(
  type: CommandType,
  payload: JsonObject,
  head: Snapshot["head"],
  id: string = crypto.randomUUID(),
): CommandEnvelope {
  if (typeof head !== "string" || !/^[a-f0-9]{64}$/.test(head))
    throw new Error("Refresh a valid lab snapshot before reviewing a command.");
  if (
    ![
      "create_question",
      "create_branch",
      "record",
      "propose_experiment",
      "pause",
      "human_start", "human_message", "human_focus", "human_accept_plan", "human_mode", "human_result_seen",
      "lab_enqueue",
      "human_context_selection", "human_context_selection_apply",
    ].includes(type)
  )
    throw new Error("This command is not available in the console.");
  validateJsonNumbers(payload);
  const copied: unknown = JSON.parse(JSON.stringify(payload));
  if (!isObject(copied))
    throw new Error("The command payload must be an object.");
  if (type === "lab_enqueue" && (!exactKeys(copied, ["item_id", "message_id"]) ||
      !admissionIdentifier(copied.item_id) || !admissionIdentifier(copied.message_id)))
    throw new Error("Admission requires only one stored message ID and one stable inbox item ID.");
  if (selectionCommand(type)) {
    validateSelectionPayload(type, copied);
    if (!/^[A-Za-z0-9_.:-]{1,200}$/.test(id) || new TextEncoder().encode(JSON.stringify({
      command_id:id,expected_head:head,type,payload:copied})).length > 32768)
      throw new Error("Exact bounded selection command required.");
  } else if (type.startsWith("human_")) {
    const keys = Object.keys(copied).sort().join();
    if (type === "human_start" ? keys !== "" :
      type !== "human_result_seen" && !safeInteger(copied.expected_version))
      throw new Error("Owner command requires its exact current version and fields.");
    if (type === "human_message" && (keys !== "expected_version,message_id,text" || !humanIdentifier(copied.message_id) ||
      typeof copied.text !== "string" || !copied.text.trim() || new TextEncoder().encode(copied.text).length > 65_536 ||
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(copied.text)))
      throw new Error("Write a valid message within 65,536 UTF-8 bytes; no text is truncated.");
    if (type === "human_focus" && (keys !== "branch_id,expected_version" || (copied.branch_id !== null && !humanIdentifier(copied.branch_id))))
      throw new Error("Choose an explicit investigation focus.");
    if (type === "human_accept_plan") {
      if (keys !== "branch_id,expected_version,plan" || !humanIdentifier(copied.branch_id))
        throw new Error("Choose the investigation and its current mode version for this plan.");
      validateHumanPlan(copied.plan);
    }
    if (type === "human_mode" && (keys !== "branch_id,expected_version,mode" || !humanIdentifier(copied.branch_id) ||
        !HUMAN_MODES.includes(copied.mode as HumanMode)))
      throw new Error("Choose an explicit investigation mode and its current version.");
    if (type === "human_result_seen" && (keys !== "outcome_id" || !humanIdentifier(copied.outcome_id)))
      throw new Error("Choose one retained result arrival to mark as seen.");
  }
  return freeze({ command_id: id, expected_head: head, type, payload: copied });
}

export function draftAfterCommand(draft: string, state: CommandState): string {
  return state.phase === "committed" && state.command.type === "human_message" &&
    state.command.payload.text === draft ? "" : draft;
}

export function validReceipt(command: CommandEnvelope, value: unknown, sessionId?: string): value is JsonObject {
  // Preliminary transport acknowledgement only. The durable flow separately
  // verifies the exact typed journal receipt before clearing saved admission.
  if (command.type === "lab_enqueue") return isObject(value) && value.schema === ADMISSION_RECEIPT &&
    value.command_id === command.command_id && value.human_session_id === sessionId;
  if (selectionCommand(command.type)) return selectionReceiptShape(value, command, sessionId);
  if (
    !isObject(value) ||
    typeof value.head !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.head)
  )
    return false;
  if (command.type.startsWith("human_")) {
    if (command.type === "human_accept_plan" || command.type === "human_mode") {
      return value.schema_version === 1 && safeInteger(value.version) && value.branch_id === command.payload.branch_id &&
        safeInteger(command.payload.expected_version) && value.version === command.payload.expected_version + 1 &&
        value.mode === (command.type === "human_accept_plan" ? "Planning" : command.payload.mode) &&
        (value.plan_digest === null ? command.type === "human_mode" && command.payload.mode !== "Execution" :
          typeof value.plan_digest === "string" && /^[a-f0-9]{64}$/.test(value.plan_digest));
    }
    if (command.type === "human_result_seen") return Boolean(sessionId) && value.session_id === sessionId &&
      value.outcome_id === command.payload.outcome_id && value.seen === true && typeof value.unchanged === "boolean" &&
      value.scientific_agreement === "not_asserted";
    if (!sessionId || value.session_id !== sessionId || !Number.isSafeInteger(value.version)) return false;
    if (command.type === "human_start") return value.version === 0;
    const expected = command.payload.expected_version;
    if (typeof expected !== "number" || !Number.isSafeInteger(expected) || expected < 0) return false;
    if (command.type === "human_message") return value.message_id === command.payload.message_id &&
      typeof value.message_id === "string" && value.message_id.length > 0 &&
      (value.duplicate === true ? value.version === expected : value.duplicate === false && value.version === expected + 1);
    return value.focus_branch_id === command.payload.branch_id &&
      (value.unchanged === true ? value.version === expected : value.unchanged === false && value.version === expected + 1);
  }
  const key = {
    create_question: "question_id",
    create_branch: "branch_id",
    record: "record_id",
    propose_experiment: "execution_id",
    pause: "paused",
    human_start: "session_id", human_message: "message_id", human_focus: "focus_branch_id",
    human_accept_plan: "branch_id", human_mode: "branch_id", human_result_seen: "outcome_id",
    lab_enqueue: "item_id",
    human_context_selection: "selection", human_context_selection_apply: "selection",
  }[command.type];
  return command.type === "pause"
    ? typeof value[key] === "boolean" && value[key] === command.payload.paused
    : typeof value[key] === "string" && String(value[key]).length > 0;
}

// Each ledger permits one send for a reviewed envelope. Unknown outcomes remain
// blocked until the durable flow obtains an authoritative exact-envelope receipt.
export class CommandLedger {
  state: CommandState = { phase: "idle" };

  prepare(
    type: CommandType,
    payload: JsonObject,
    head: Snapshot["head"],
  ): CommandState {
    if (commandsBlocked(this.state))
      throw new Error(
        "Resolve the pending command before preparing another command.",
      );
    this.state = {
      phase: "review",
      command: prepareCommand(type, payload, head),
    };
    return this.state;
  }

  discardReview(): CommandState {
    if (
      this.state.phase === "review" ||
      this.state.phase === "rejected" ||
      this.state.phase === "acknowledged" || this.state.phase === "committed" || this.state.phase === "admitted"
    )
      this.state = { phase: "idle" };
    return this.state;
  }

  async send(
    token: string,
    currentHead: Snapshot["head"],
    timeoutMs = 30_000,
    sessionId?: string,
  ): Promise<CommandState> {
    if (this.state.phase !== "review")
      throw new Error("Only an unsent reviewed command can be sent.");
    if (!token.trim())
      throw new Error("Connect to the lab before sending a command.");
    const command = this.state.command;
    if (currentHead !== command.expected_head)
      throw new Error(
        "The snapshot changed. Discard this unsent review and review the command again.",
      );
    this.state = { phase: "sending", command };
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch("/api/commands", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "X-Lab-Command": "1",
          Accept: "application/json",
        },
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        signal: controller.signal,
        body: JSON.stringify(command),
      });
      if ([400, 401, 403, 404, 409, 413, 422].includes(response.status)) {
        const message =
          response.status === 409
            ? "The service rejected this command because its state or prerequisites changed. Refresh before preparing a new command."
            : response.status === 401 || response.status === 403
              ? "The service denied this command. Check the session and permissions."
              : `The service rejected this command (${response.status}). Review its fields and the server requirements.`;
        this.state = { phase: "rejected", command, message };
      } else if (!response.ok) {
        this.state = {
          phase: "uncertain",
          command,
          message:
            "The service did not confirm whether the command committed. Do not resend it or create a replacement command.",
        };
      } else {
        const value: unknown = await response.json();
        this.state = validReceipt(command, value, sessionId)
          ? { phase: "acknowledged", command, receipt: value }
          : {
              phase: "uncertain",
              command,
              message:
                "The response was not a valid command receipt. The command may have committed; do not resend it.",
            };
      }
    } catch {
      this.state = {
        phase: "uncertain",
        command,
        message:
          "The connection ended before a valid receipt arrived. The command may have committed; do not resend it.",
      };
    } finally {
      clearTimeout(timeout);
    }
    return this.state;
  }
}

export function parseSpecification(text: string): JsonObject {
  validateNumericTokens(text);
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("Enter a valid JSON specification object.");
  }
  if (!isObject(value) || Object.keys(value).length === 0)
    throw new Error("The specification must be a nonempty JSON object.");
  validateJsonNumbers(value);
  if (
    Object.keys(value).some((key) =>
      ["command_id", "tool_call_id", "request_id"].includes(key),
    )
  )
    throw new Error(
      "Transport identities do not belong in a scientific specification.",
    );
  return value;
}

export function reservationNanos(text: string): number {
  if (!/^\d+(?:\.\d{1,9})?$/.test(text.trim()))
    throw new Error(
      "Enter a nonnegative USD amount with at most nine decimal places.",
    );
  const [dollars, fraction = ""] = text.trim().split(".");
  const nanos =
    BigInt(dollars) * 1_000_000_000n + BigInt(fraction.padEnd(9, "0"));
  if (nanos > BigInt(Number.MAX_SAFE_INTEGER))
    throw new Error("This amount exceeds the console's exact numeric range.");
  return Number(nanos);
}
