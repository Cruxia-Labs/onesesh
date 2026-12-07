export interface EvidenceTable {
  name: string;
  fields: string[];
  rows: string[][];
}

class NumberToken {
  readonly source: string | undefined;
  constructor(source: string | undefined) { this.source = source; }
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof NumberToken);
}

/** Only complete, uniformly shaped rows enter the table view. Retain the source spelling of numbers. */
export function evidenceTables(bytes: Uint8Array): EvidenceTable[] {
  if (bytes.length > 2 * 1024 * 1024) return [];
  let document: unknown;
  try {
    const text = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
    document = JSON.parse(text, (_key: string, value: unknown, context?: {source?: string}) =>
      typeof value === "number" ? new NumberToken(context?.source) : value);
  } catch { return []; }
  const candidates = Array.isArray(document) ? [["Rows", document] as const] : record(document) ? Object.entries(document) : [];
  const tables: EvidenceTable[] = [];
  for (const [name, items] of candidates) {
    if (!Array.isArray(items) || items.length < 1 || items.length > 512 || !record(items[0])) continue;
    const fields = Object.keys(items[0]);
    if (!fields.length || fields.length > 32) continue;
    const rows: string[][] = [];
    for (const item of items) {
      if (!record(item) || Object.keys(item).length !== fields.length) break;
      const cells: string[] = [];
      for (const field of fields) {
        if (!Object.hasOwn(item, field)) break;
        const value = item[field];
        if (value instanceof NumberToken && typeof value.source === "string") cells.push(value.source);
        else if (value === null || typeof value === "string" || typeof value === "boolean") cells.push(JSON.stringify(value));
        else break;
      }
      if (cells.length !== fields.length) break;
      rows.push(cells);
    }
    if (rows.length === items.length) tables.push({name, fields, rows});
  }
  return tables;
}
