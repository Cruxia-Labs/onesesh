import { isObject, parseSnapshot } from "./model.ts";
import type { Evidence, Snapshot } from "./types.ts";
import { validateCompleteReply, type CompleteReply, type VisibleReply } from "./visibleReplies.ts";
import { parseRequestContext, type ExpectedContext } from "./requestContext.ts";

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// Miriel api.ts / MethodPanel.tsx patterns adapted: no-store reads, cancellation,
// revision binding, and explicit errors. This service has no mutating read path.
async function read(
  path: string,
  token: string,
  signal: AbortSignal,
): Promise<unknown> {
  if (!token.trim())
    throw new ApiError(401, "Enter a session token to read this lab.");
  const response = await fetch(path, {
    method: "GET",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    signal,
  });
  if (!response.ok) {
    const message =
      response.status === 401 || response.status === 403
        ? "Access was denied. Check the session token and the evidence permissions."
        : response.status === 409
          ? "The retained read conflicts with the selected snapshot. Refresh the snapshot before reading again."
        : response.status === 404
          ? "This retained item is unavailable. Refresh the snapshot to check its reference."
          : `The local service could not complete this read (${response.status}). Check the service and retry.`;
    throw new ApiError(response.status, message);
  }
  try {
    return await response.json();
  } catch {
    throw new ApiError(
      502,
      "The service returned an unreadable response. Check the local service and retry.",
    );
  }
}

export async function getSnapshot(
  token: string,
  signal: AbortSignal,
): Promise<Snapshot> {
  return parseSnapshot(await read("/api/snapshot", token, signal));
}

export async function getRequestContext(token: string, expected: ExpectedContext, signal: AbortSignal) {
  // Validate the request identity before constructing any transport path.
  if (![expected.owner, expected.request.execution_id, expected.request.attempt_id]
      .every(x => /^[A-Za-z0-9_.:-]{1,200}$/.test(x)) ||
      ![expected.head, expected.request.request_sha256].every(x => /^[a-f0-9]{64}$/.test(x)))
    throw new Error("No verified request identity is available for context inspection.");
  const query = new URLSearchParams({attempt_id: expected.request.attempt_id,
    request_sha256: expected.request.request_sha256, head: expected.head});
  return parseRequestContext(await read(`/api/request-context/${encodeURIComponent(expected.request.execution_id)}?${query}`,
    token, signal), expected);
}

export async function getEvidence(
  token: string,
  sha256: string,
  head: Snapshot["head"],
  signal: AbortSignal,
): Promise<Evidence> {
  if (!/^[a-f0-9]{64}$/.test(sha256))
    throw new Error("The evidence reference is not a valid SHA-256 digest.");
  const value = await read(`/api/evidence/${sha256}`, token, signal);
  if (
    !isObject(value) ||
    value.read_only !== true ||
    value.sha256 !== sha256 ||
    typeof value.text !== "string" ||
    typeof value.media_type !== "string" ||
    typeof value.size_bytes !== "number" ||
    value.size_bytes < 0 ||
    !Number.isSafeInteger(value.size_bytes)
  ) {
    throw new Error(
      "This evidence has no supported text preview. Its bytes have not been displayed.",
    );
  }
  if (value.head !== head)
    throw new Error(
      "The lab changed after this snapshot. Refresh before reading the evidence.",
    );
  return value as Evidence;
}

export async function getVisibleReply(token: string, reply: VisibleReply, snapshotHead: string,
  signal: AbortSignal): Promise<CompleteReply> {
  if (!/^[A-Za-z0-9_.:-]{1,120}$/.test(reply.outcome_id) || reply.text_omission !== "snapshot_text_budget")
    throw new Error("No complete normalized text accessor is available for this reply.");
  return validateCompleteReply(await read(`/api/visible-replies/${encodeURIComponent(reply.outcome_id)}`, token, signal), reply, snapshotHead);
}

export function errorMessage(error: unknown): string {
  return error instanceof Error && error.name !== "TypeError"
    ? error.message
    : "The local service could not be reached. Check that it is running, then retry.";
}

// A superseded request must be harmless even if the transport ignores abort.
export class ReadCoordinator {
  private controller: AbortController | null = null;
  private generation = 0;

  async run<T>(
    readValue: (signal: AbortSignal) => Promise<T>,
  ): Promise<{ current: true; value: T } | { current: false }> {
    this.cancel();
    const generation = this.generation;
    const controller = new AbortController();
    this.controller = controller;
    try {
      const value = await readValue(controller.signal);
      return generation === this.generation && !controller.signal.aborted
        ? { current: true, value }
        : { current: false };
    } catch (error) {
      if (generation !== this.generation || controller.signal.aborted)
        return { current: false };
      throw error;
    } finally {
      if (this.controller === controller) this.controller = null;
    }
  }

  cancel(): void {
    this.generation += 1;
    this.controller?.abort();
    this.controller = null;
  }
}
