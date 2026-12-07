import { createElement as h } from "react";
import { queueStates, type OperatingQueue } from "./operatingQueue.ts";

/** Pure read-only presentation: no requests, credentials or command callbacks. */
export function OperatingQueuePanel({state}: {state: OperatingQueue}) {
  return h("section", {className: "owner-continuity", "aria-label": "Background work"},
    h("h2", null, "Background work"),
    h("p", {className: "continuity-read-only"}, "Read-only aggregate observation"),
    h("p", {className: "continuity-note"}, "Observed separately from the conversation; not an atomic snapshot with its revision. Counts are lab-wide, not per investigation."),
    state.phase === "unknown" ? h("p", null, state.reason === "absent"
      ? "Background status was not supplied. Readiness and work counts are unknown."
      : "Background status could not be validated. Readiness and work counts are unknown; refresh to read again.") :
      h("div", null,
        h("p", null, `Queue ready flag: ${state.ready ? "yes" : "no"}. Admissions stopped: ${state.admissionsStopped ? "yes" : "no"}. Worker thread observed: ${state.threadAlive ? "yes" : "no"}.`),
        state.fatal && h("p", {className: "continuity-caution"}, "The queue reports a fatal condition. Operator reconciliation is needed."),
        h("p", null, `Active calls: ${state.activeCalls}. Retained items: ${state.items}.`),
        h("dl", {className: "continuity-facts"}, ...queueStates.flatMap(key => [
          h("dt", {key: `${key}-label`}, key[0].toUpperCase() + key.slice(1)),
          h("dd", {key}, state.states[key] ?? 0)])),
        ((state.states.held ?? 0) + (state.states.consumed ?? 0) > 0) &&
          h("p", {className: "continuity-caution"}, "Held or consumed items require reconciliation; this view does not retry them.")),
    h("p", {className: "continuity-note"}, "Returned is a queue state, not scientific completion. This observation grants no dispatch or retry authority."));
}
