import { budgetAmount, isObject, readable } from "./model.ts";
import type { Entity, JsonObject, JsonValue } from "./types.ts";

export function needsReconciliation(raw: JsonObject): boolean {
  return raw.needs_reconciliation === true || raw.needs_reconciliation === 1;
}

export function reconciliationLabel(raw: JsonObject): string {
  if (needsReconciliation(raw)) return "Required; current outcome uncertain";
  if (raw.needs_reconciliation === false || raw.needs_reconciliation === 0) return "Not flagged";
  return "Not recorded";
}

function sorted(value: JsonValue): JsonValue {
  if (Array.isArray(value)) return value.map(sorted);
  if (isObject(value))
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, sorted(value[key])]),
    );
  return value;
}

export function comparisonRows(
  left: Entity,
  right: Entity,
): { label: string; left: string; right: string; different: boolean }[] {
  const show = (value: JsonValue | undefined): string =>
    value === undefined || value === null
      ? "Not recorded"
      : typeof value === "string"
        ? value
        : JSON.stringify(sorted(value));
  const leftSpec = isObject(left.raw.spec) ? left.raw.spec : {};
  const rightSpec = isObject(right.raw.spec) ? right.raw.spec : {};
  const rows = [
    ["Status", left.status, right.status],
    ["Current reconciliation", reconciliationLabel(left.raw), reconciliationLabel(right.raw)],
    ["Branch", left.branchId, right.branchId],
    ["Model", left.modelId, right.modelId],
    [
      "Reservation",
      budgetAmount(left.raw.reservation_nano_usd),
      budgetAmount(right.raw.reservation_nano_usd),
    ],
    [
      "Settled spend",
      budgetAmount(left.raw.settled_spend_nano_usd),
      budgetAmount(right.raw.settled_spend_nano_usd),
    ],
    ...[...new Set([...Object.keys(leftSpec), ...Object.keys(rightSpec)])]
      .sort()
      .map((key) => [`Spec: ${readable(key)}`, leftSpec[key], rightSpec[key]]),
  ];
  return rows.map(([label, leftValue, rightValue]) => ({
    label: String(label),
    left: show(leftValue),
    right: show(rightValue),
    different: show(leftValue) !== show(rightValue),
  }));
}
