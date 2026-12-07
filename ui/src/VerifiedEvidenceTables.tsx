import {useState} from "react";
import type {EvidenceTable} from "./evidenceTables.ts";

export function VerifiedEvidenceTables({tables}: {tables: EvidenceTable[]}) {
  const [selected, setSelected] = useState<string | null>(null);
  return tables.map(table => <div key={table.name}>
    <button type="button" aria-expanded={selected === table.name}
      onClick={() => setSelected(selected === table.name ? null : table.name)}>
      {table.name} · {table.rows.length} {table.rows.length === 1 ? "row" : "rows"}
    </button>
    {selected === table.name && <div className="rc-setup-table" role="region" aria-label={table.name} tabIndex={0}>
      <table><caption>{table.name}</caption>
        <thead><tr>{table.fields.map(field => <th key={field} scope="col">{field}</th>)}</tr></thead>
        <tbody>{table.rows.map((row, index) => <tr key={index}>
          {row.map((cell, col) => <td key={table.fields[col]}><code>{cell}</code></td>)}
        </tr>)}</tbody>
      </table>
    </div>}
  </div>);
}
