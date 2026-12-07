import {
  conversationBytes,
  conversationCanonical,
  conversationHash,
  conversationId,
  conversationInteger,
  conversationObject,
  conversationSha,
  requireConversation,
  validConversationContent,
  type ConversationInfo,
  type ConversationInvestigation,
  type ConversationSession,
} from "./rustConversation.ts";

export type CatechismActionKind = "investigate" | "run_check" | "teach" | "adopt_child" | "reopen";
export type CatechismCommandRoute = "/v2/commands" | "/v2/science/commands";

export interface CatechismCommandEnvelope {
  schema_version: 2;
  command_id: string;
  expected_head: string;
  preconditions: Record<string, number>;
  type: "investigation.create" | "queue.enqueue" | "science.grant" | "session.set_focus";
  payload: Record<string, unknown>;
}

export interface CatechismPreparedReview {
  format: "1sesh.catechism-prepared-command.v2";
  action: CatechismActionKind;
  route: CatechismCommandRoute;
  returnReadPath?: string;
  generation: string;
  observedSequence: number;
  dispatchAuthorized: false;
  envelope: CatechismCommandEnvelope;
  requestJson: string;
  requestBytes: number;
  requestHash: string;
}

const REQUEST_BYTE_LIMIT = 256 * 1024;

async function buildPreparedReview(
  action: CatechismActionKind,
  route: CatechismCommandRoute,
  info: ConversationInfo,
  envelope: CatechismCommandEnvelope,
  returnReadPath?: string,
): Promise<CatechismPreparedReview> {
  requireConversation(
    conversationId(info.generation) &&
      conversationHash(info.head) &&
      conversationInteger(info.sequence) &&
      info.sequence < Number.MAX_SAFE_INTEGER &&
      envelope.schema_version === 2 &&
      conversationId(envelope.command_id) &&
      envelope.expected_head === info.head,
    "Prepared Catechism command requires a verified /v2 lab snapshot.",
  );
  const requestJson = conversationCanonical(envelope);
  const requestBytes = conversationBytes(requestJson);
  requireConversation(requestBytes <= REQUEST_BYTE_LIMIT, "Prepared Catechism command exceeds the 256 KiB /v2 limit.");
  const requestHash = await conversationSha(requestJson);
  return {
    format: "1sesh.catechism-prepared-command.v2",
    action,
    route,
    ...(returnReadPath ? {returnReadPath} : {}),
    generation: info.generation,
    observedSequence: info.sequence,
    dispatchAuthorized: false,
    envelope,
    requestJson,
    requestBytes,
    requestHash,
  };
}

/** 1. Investigate — prepare `/v2/commands` `investigation.create` review envelope. */
export async function prepareCatechismInvestigate(
  info: ConversationInfo,
  session: ConversationSession,
  input: {investigationId: string; question: string; commandId?: string},
): Promise<CatechismPreparedReview> {
  requireConversation(
    conversationId(session.id) &&
      conversationInteger(session.version, 1) &&
      conversationId(input.investigationId) &&
      validConversationContent(input.question),
    "Enter a valid investigation ID and question (1..65,536 UTF-8 bytes).",
  );
  const commandId = input.commandId ?? crypto.randomUUID();
  return buildPreparedReview("investigate", "/v2/commands", info, {
    schema_version: 2,
    command_id: commandId,
    expected_head: info.head,
    preconditions: {
      [`session:${session.id}`]: session.version,
      [`investigation:${input.investigationId}`]: 0,
    },
    type: "investigation.create",
    payload: {
      session_id: session.id,
      investigation_id: input.investigationId,
      question: input.question,
    },
  });
}

/** 2. Run check — prepare `/v2/commands` `queue.enqueue` (`catechism_run_check`) review envelope. */
export async function prepareCatechismRunCheck(
  info: ConversationInfo,
  investigation: ConversationInvestigation,
  input: {itemId: string; checkpointId: string; profileId: string; commandId?: string},
): Promise<CatechismPreparedReview> {
  requireConversation(
    conversationId(investigation.id) &&
      conversationInteger(investigation.version, 1) &&
      conversationId(input.itemId) &&
      conversationId(input.checkpointId) &&
      conversationId(input.profileId),
    "Enter valid queue item, checkpoint, and enrolled instrument profile IDs.",
  );
  const commandId = input.commandId ?? crypto.randomUUID();
  return buildPreparedReview("run_check", "/v2/commands", info, {
    schema_version: 2,
    command_id: commandId,
    expected_head: info.head,
    preconditions: {
      [`investigation:${investigation.id}`]: investigation.version,
      [`queue:${input.itemId}`]: 0,
    },
    type: "queue.enqueue",
    payload: {
      item_id: input.itemId,
      investigation_id: investigation.id,
      operation: "catechism_run_check",
      arguments: {
        checkpoint_id: input.checkpointId,
        profile_id: input.profileId,
      },
      after: [],
    },
  });
}

/** 3. Teach — prepare `/v2/commands` `queue.enqueue` (`catechism_teach_child`) review envelope.
 * Note: `learningRateMicros` uses integer micro-units (e.g. 1000 = 0.001, 500 = 0.0005)
 * because `lab-core` canonical JSON strictly forbids floating-point numbers. */
export async function prepareCatechismTeach(
  info: ConversationInfo,
  investigation: ConversationInvestigation,
  input: {
    itemId: string;
    parentCheckpointId: string;
    childCheckpointId: string;
    updates: number;
    learningRateMicros?: number | null;
    commandId?: string;
  },
): Promise<CatechismPreparedReview> {
  const lr = input.learningRateMicros ?? null;
  requireConversation(
    conversationId(investigation.id) &&
      conversationInteger(investigation.version, 1) &&
      conversationId(input.itemId) &&
      conversationId(input.parentCheckpointId) &&
      conversationId(input.childCheckpointId) &&
      input.parentCheckpointId !== input.childCheckpointId &&
      conversationInteger(input.updates, 1) &&
      input.updates <= 10_000 &&
      (lr === null || (conversationInteger(lr, 1) && lr <= 1_000_000)),
    "Enter distinct parent/child checkpoint IDs, integer updates (1..10,000), and optional integer micro-LR.",
  );
  const commandId = input.commandId ?? crypto.randomUUID();
  return buildPreparedReview("teach", "/v2/commands", info, {
    schema_version: 2,
    command_id: commandId,
    expected_head: info.head,
    preconditions: {
      [`investigation:${investigation.id}`]: investigation.version,
      [`queue:${input.itemId}`]: 0,
    },
    type: "queue.enqueue",
    payload: {
      item_id: input.itemId,
      investigation_id: investigation.id,
      operation: "catechism_teach_child",
      arguments: {
        parent_checkpoint_id: input.parentCheckpointId,
        child_checkpoint_id: input.childCheckpointId,
        updates: input.updates,
        ...(lr !== null ? {learning_rate_micros: lr} : {}),
      },
      after: [],
    },
  });
}

/** 4. Adopt child — prepare `/v2/science/commands` `science.grant` (when a retained lineage-decision
 * artifact digest is supplied) or `/v2/commands` `queue.enqueue` (`catechism_adopt_child` / `catechism_reject_child`). */
export async function prepareCatechismAdoptChild(
  info: ConversationInfo,
  investigation: ConversationInvestigation,
  input:
    | {
        mode: "grant";
        grantId: string;
        artifactSha256: string;
        commandId?: string;
      }
    | {
        mode: "queue";
        itemId: string;
        parentCheckpointId: string;
        childCheckpointId: string;
        decision: "adopted" | "rejected";
        commandId?: string;
      },
): Promise<CatechismPreparedReview> {
  requireConversation(
    conversationId(investigation.id) && conversationInteger(investigation.version, 1),
    "Open a valid investigation before preparing a child lineage decision.",
  );
  const commandId = input.commandId ?? crypto.randomUUID();
  if (input.mode === "grant") {
    requireConversation(
      conversationId(input.grantId) && conversationHash(input.artifactSha256),
      "Enter a valid grant ID and 64-character lowercase SHA-256 lineage decision digest.",
    );
    return buildPreparedReview("adopt_child", "/v2/science/commands", info, {
      schema_version: 2,
      command_id: commandId,
      expected_head: info.head,
      preconditions: {
        [`scientific_grant:${input.grantId}`]: 0,
      },
      type: "science.grant",
      payload: {
        grant_id: input.grantId,
        investigation_id: investigation.id,
        artifact_sha256: input.artifactSha256,
        active: true,
      },
    });
  }
  requireConversation(
    conversationId(input.itemId) &&
      conversationId(input.parentCheckpointId) &&
      conversationId(input.childCheckpointId) &&
      input.parentCheckpointId !== input.childCheckpointId &&
      (input.decision === "adopted" || input.decision === "rejected"),
    "Enter valid queue item, distinct parent/child checkpoint IDs, and an adopted/rejected decision.",
  );
  return buildPreparedReview("adopt_child", "/v2/commands", info, {
    schema_version: 2,
    command_id: commandId,
    expected_head: info.head,
    preconditions: {
      [`investigation:${investigation.id}`]: investigation.version,
      [`queue:${input.itemId}`]: 0,
    },
    type: "queue.enqueue",
    payload: {
      item_id: input.itemId,
      investigation_id: investigation.id,
      operation: input.decision === "adopted" ? "catechism_adopt_child" : "catechism_reject_child",
      arguments: {
        parent_checkpoint_id: input.parentCheckpointId,
        child_checkpoint_id: input.childCheckpointId,
        decision: input.decision,
      },
      after: [],
    },
  });
}

/** 5. Reopen — prepare `/v2/commands` `session.set_focus` review envelope paired with the
 * scoped `/v2/sessions/{session}/investigations/{investigation}/return` episode read path. */
export async function prepareCatechismReopen(
  info: ConversationInfo,
  session: ConversationSession,
  target: ConversationInvestigation,
  input: {focusVersion?: number; commandId?: string} = {},
): Promise<CatechismPreparedReview> {
  const focusVersion = input.focusVersion ?? session.focus?.version ?? 0;
  requireConversation(
    conversationId(session.id) &&
      conversationInteger(session.version, 1) &&
      conversationId(target.id) &&
      target.session === session.id &&
      conversationInteger(target.version, 1) &&
      conversationInteger(focusVersion) &&
      focusVersion < Number.MAX_SAFE_INTEGER,
    "Target investigation must belong to the open session with a valid focus version.",
  );
  const commandId = input.commandId ?? crypto.randomUUID();
  const returnReadPath = `/v2/sessions/${session.id}/investigations/${target.id}/return`;
  return buildPreparedReview(
    "reopen",
    "/v2/commands",
    info,
    {
      schema_version: 2,
      command_id: commandId,
      expected_head: info.head,
      preconditions: {
        [`session:${session.id}`]: session.version,
        [`session_focus:${session.id}`]: focusVersion,
        [`investigation:${target.id}`]: target.version,
      },
      type: "session.set_focus",
      payload: {
        session_id: session.id,
        investigation_id: target.id,
      },
    },
    returnReadPath,
  );
}

/** Verify a serialized `CatechismPreparedReview` packet offline before operator inspection or commit. */
export async function verifyCatechismPreparedReview(raw: string): Promise<CatechismPreparedReview> {
  requireConversation(conversationBytes(raw) <= 512 * 1024, "Prepared Catechism review packet exceeds 512 KiB.");
  const obj = conversationObject(JSON.parse(raw));
  requireConversation(
    obj.format === "1sesh.catechism-prepared-command.v2" &&
      (obj.action === "investigate" ||
        obj.action === "run_check" ||
        obj.action === "teach" ||
        obj.action === "adopt_child" ||
        obj.action === "reopen") &&
      (obj.route === "/v2/commands" || obj.route === "/v2/science/commands") &&
      conversationId(obj.generation) &&
      conversationInteger(obj.observedSequence) &&
      obj.dispatchAuthorized === false &&
      typeof obj.requestJson === "string" &&
      conversationInteger(obj.requestBytes, 1) &&
      conversationHash(obj.requestHash),
    "Prepared Catechism review metadata is invalid.",
  );
  const env = conversationObject(obj.envelope);
  requireConversation(
    env.schema_version === 2 &&
      conversationId(env.command_id) &&
      conversationHash(env.expected_head) &&
      (env.type === "investigation.create" ||
        env.type === "queue.enqueue" ||
        env.type === "science.grant" ||
        env.type === "session.set_focus"),
    "Prepared Catechism command envelope is invalid.",
  );
  const canonical = conversationCanonical(env);
  const bytes = conversationBytes(canonical);
  const digest = await conversationSha(canonical);
  requireConversation(
    canonical === obj.requestJson && bytes === obj.requestBytes && digest === obj.requestHash,
    "Prepared Catechism review canonical JSON or SHA-256 request binding does not match.",
  );
  return obj as unknown as CatechismPreparedReview;
}
