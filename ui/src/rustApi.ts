import { parseRustContext, parseRustInfo, validId, type RustContext, type RustInfo } from "./rustContext.ts";

export class RustReadError extends Error {
  readonly status: number;
  constructor(status: number, message: string) { super(message); this.name = "RustReadError"; this.status = status; }
}
const MAX_RESPONSE_BYTES = 48 * 1024 * 1024; // Two escaped 4 MiB JSON strings plus bounded metadata.
async function read(path: string, token: string, signal: AbortSignal): Promise<unknown> {
  signal.throwIfAborted();
  if (!token.trim() || /[\r\n]/.test(token)) throw new RustReadError(401, "Enter a session token to read this lab.");
  const response = await fetch(path, {method: "GET", headers: {Authorization: `Bearer ${token}`, Accept: "application/json"},
    credentials: "omit", cache: "no-store", redirect: "error", signal});
  if (!response.ok) {
    const message = response.status === 401 || response.status === 403 ? "Access was denied. Reconnect with a valid session token." :
      response.status === 409 ? "The retained context is unavailable under the current access or runtime conditions. Its source bodies have been cleared." :
      response.status === 404 ? "This context ID is unavailable. Check the retained ID and try again." :
      "The lab could not complete this read. Check the service, then retry.";
    throw new RustReadError(response.status, message);
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) throw new RustReadError(502, "The lab returned an unsupported response format.");
  const declared = response.headers.get("content-length");
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > MAX_RESPONSE_BYTES))
    throw new RustReadError(502, "The retained response exceeds the supported read size.");
  const reader = response.body?.getReader();
  if (!reader) throw new RustReadError(502, "The lab returned an empty response.");
  const decoder = new TextDecoder("utf-8", {fatal: true});
  let total = 0, body = "";
  try {
    while (true) {
      const part = await reader.read(); if (part.done) break;
      total += part.value.byteLength;
      if (total > MAX_RESPONSE_BYTES) throw new RustReadError(502, "The retained response exceeds the supported read size.");
      body += decoder.decode(part.value, {stream: true});
    }
    body += decoder.decode();
    return JSON.parse(body);
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error instanceof RustReadError || signal.aborted) throw error;
    throw new RustReadError(502, "The lab returned unreadable retained data. No source bodies are displayed.");
  } finally { reader.releaseLock(); }
}
export async function getRustInfo(token: string, signal: AbortSignal): Promise<RustInfo> {
  return parseRustInfo(await read("/v2/info", token, signal));
}
export async function getRustContext(token: string, id: string, generation: string, signal: AbortSignal): Promise<RustContext> {
  if (!validId(id) || !validId(generation)) throw new Error("Enter a valid retained context ID and connect to the lab first.");
  const before = await getRustInfo(token, signal);
  if (before.generation !== generation) throw new RustReadError(409, "The lab identity changed. Reconnect before reading a context.");
  const value = await read(`/v2/context/${encodeURIComponent(id)}`, token, signal);
  const parsed = await parseRustContext(value, id);
  signal.throwIfAborted();
  const after = await getRustInfo(token, signal);
  if (after.generation !== generation || after.schema_version !== before.schema_version)
    throw new RustReadError(409, "The lab identity changed during this read. Reconnect before reading a context.");
  return parsed;
}
export function rustReadMessage(error: unknown): string {
  if (error instanceof Error && error.name !== "TypeError" && error.name !== "AbortError") return error.message;
  return "The lab could not be reached. Check the connection and retry.";
}
/** Invalidates stale work even when a transport ignores AbortSignal. */
export class RustReadCoordinator {
  private active: AbortController | null = null;
  private version = 0;
  cancel(): void { this.version += 1; this.active?.abort(); this.active = null; }
  async run<T>(operation: (signal: AbortSignal) => Promise<T>): Promise<{current: true; value: T} | {current: false}> {
    this.cancel(); const version = this.version; const controller = new AbortController(); this.active = controller;
    try {
      const value = await operation(controller.signal);
      return version === this.version && !controller.signal.aborted ? {current: true, value} : {current: false};
    } catch (error) { if (version !== this.version || controller.signal.aborted) return {current: false}; throw error; }
    finally { if (this.active === controller) this.active = null; }
  }
}
