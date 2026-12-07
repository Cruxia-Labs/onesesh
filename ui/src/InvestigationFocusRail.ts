import { createElement as h } from "react";
import { modeLabel, type InvestigationView } from "./onesesh.ts";

export interface InvestigationFocusRailProps {
  focusBranchId: string | null;
  investigations: InvestigationView[];
  onSelectInvestigation?: (branchId: string | null) => void;
  pending: boolean;
}

/** Explicit routing controls only. The parent owns every durable command. */
export function InvestigationFocusRail({focusBranchId, investigations, onSelectInvestigation,
  pending}: InvestigationFocusRailProps) {
  function focusButton(branchId: string | null, label: string) {
    const current = focusBranchId === branchId;
    const disabled = !onSelectInvestigation || pending || current;
    return h("button", {type: "button", "aria-current": current ? "true" : undefined,
      disabled, onClick: () => { if (!disabled) onSelectInvestigation?.(branchId); }}, label);
  }
  return h("nav", {className: "onesesh-rail", "aria-label": "Investigations"},
    h("h2", null, "Investigations"),
    !investigations.length && h("p", null, "No investigations supplied."),
    h("ul", null,
      h("li", {key: "general-conversation"}, focusButton(null, "General conversation"),
        h("span", null, "New messages have no investigation association.")),
      ...investigations.map((item) => h("li", {key: `branch:${item.branch_id}`},
        focusButton(item.branch_id, item.label),
        h("span", null, modeLabel(item.mode)),
        h("span", null, `Work: ${item.work_status ?? "Not supplied"}`)))),
    h("p", {className: "onesesh-note"}, "Focus does not cancel work or change its mode."));
}
