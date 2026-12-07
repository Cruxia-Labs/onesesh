import type {ConversationFetch} from "./rustConversationApi.ts";
import {conversationHash, requireConversation} from "./rustConversation.ts";

const LIMIT = 16 * 1024 * 1024;
const route = /^\/v2\/sessions\/[A-Za-z0-9_-]{1,120}\/investigations\/[A-Za-z0-9_-]{1,120}\/evidence\/[A-Za-z0-9_-]{1,120}\/([1-9][0-9]{0,19})\?generation=[A-Za-z0-9_-]{1,120}(?:&expected_head=[a-f0-9]{64})?$/;

/** Fetch only the explicitly selected, versioned evidence in the current lab. */
export async function fetchEpisodeEvidence(transport: ConversationFetch, token: string, path: string,
  expectedSha256: string, signal?: AbortSignal, requestDeadlineMs = 15_000): Promise<Uint8Array> {
  const match = route.exec(path);
  requireConversation(match && match[0] === path && BigInt(match[1]) <= 0xffffffffffffffffn,
    "Select a versioned evidence grant in this investigation.");
  requireConversation(conversationHash(expectedSha256) && expectedSha256.length === 64, "Invalid evidence digest.");
  requireConversation(/^[!-~]+$/.test(token) && !/\s/.test(token), "Enter a valid token for this private lab.");
  requireConversation(Number.isSafeInteger(requestDeadlineMs) && requestDeadlineMs > 0 && requestDeadlineMs <= 60_000);
  signal?.throwIfAborted();
  const controller = new AbortController();
  const deadline = performance.now() + requestDeadlineMs;
  function checkDeadline() {
    if (performance.now() >= deadline) controller.abort(new Error("The evidence read timed out."));
    controller.signal.throwIfAborted();
  }
  const abort = () => controller.abort(signal?.reason);
  signal?.addEventListener("abort", abort, {once: true});
  const timeout = setTimeout(() => controller.abort(new Error("The evidence read timed out.")), requestDeadlineMs);
  const interrupted = new Promise<never>((_, reject) => controller.signal.addEventListener("abort",
    () => reject(controller.signal.reason), {once: true}));

  async function receive() {
    const response = await transport(path, {method: "GET", mode: "same-origin", credentials: "omit",
      redirect: "error", cache: "no-store", signal: controller.signal,
      headers: {Authorization: `Bearer ${token}`, Accept: "application/octet-stream"}});
    let complete = false;
    try {
      checkDeadline();
      requireConversation(response.status === 200 && !response.redirected && response.type !== "opaqueredirect",
        "The lab did not return the selected evidence. Refresh its grant before reading again.");
      if (response.url) {
        requireConversation(globalThis.location && response.url === new URL(path, globalThis.location.origin).href,
          "The evidence response came from a different location.");
      }
      const headers = response.headers, type = headers.get("content-type") ?? "";
      requireConversation(!type.includes(",") && type.split(";", 1)[0].trim().toLowerCase() === "application/octet-stream" &&
        headers.get("x-artifact-sha256") === expectedSha256, "The evidence response has a different type or digest.");
      const length = headers.get("content-length");
      requireConversation(length !== null && /^(0|[1-9][0-9]{0,7})$/.test(length) && Number(length) <= LIMIT &&
        !headers.has("transfer-encoding") && (!headers.has("content-encoding") || headers.get("content-encoding") === "identity"),
        "The evidence response has invalid byte framing.");
      requireConversation((headers.get("cache-control") ?? "").toLowerCase().split(",").some(value => value.trim() === "no-store"),
        "The lab did not mark the scoped evidence private to this read.");
      const bytes = new Uint8Array(Number(length));
      let used = 0;
      const reader = response.body?.getReader();
      if (reader) {
        const cancel = () => { void reader.cancel(controller.signal.reason).catch(() => {}); };
        controller.signal.addEventListener("abort", cancel, {once: true});
        try {
          for (;;) {
            const {value, done} = await reader.read();
            checkDeadline();
            if (done) break;
            requireConversation(value.byteLength <= bytes.length - used, "More evidence bytes arrived than declared.");
            bytes.set(value, used);
            used += value.byteLength;
          }
        } finally {
          controller.signal.removeEventListener("abort", cancel);
          reader.releaseLock();
        }
      }
      requireConversation(used === bytes.length, "The evidence body was incomplete.");
      const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      requireConversation(Array.from(hash, byte => byte.toString(16).padStart(2, "0")).join("") === expectedSha256,
        "The evidence bytes differ from the selected digest.");
      checkDeadline();
      complete = true;
      return bytes;
    } finally {
      if (!complete && response.body && !response.body.locked) void response.body.cancel().catch(() => {});
    }
  }
  try {
    return await Promise.race([receive(), interrupted]);
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
  }
}

export function downloadEpisodeEvidence(bytes: Uint8Array, digest: string) {
  const url = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
  const link = document.createElement("a");
  link.href = url; link.download = digest + ".bin";
  document.body.appendChild(link);
  try { link.click(); }
  finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 0); }
}
