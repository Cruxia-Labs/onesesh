import { digestLabel, field } from "./model.ts";
import { comparisonRows, needsReconciliation } from "./comparison.ts";
import type { Entity, ReadModel } from "./types.ts";

export function RunComparison({
  model,
  selected,
  compareRunId,
  onCompare,
}: {
  model: ReadModel;
  selected: Entity;
  compareRunId: string;
  onCompare: (id: string) => void;
}) {
  const comparison = model.runs.find(
    (run) => run.id === compareRunId && run.id !== selected.id,
  );
  return (
    <details className="run-comparison" open={comparison ? true : undefined}>
      <summary>
        Compare this run <span>Declared specification and accounting only</span>
      </summary>
      <label>
        Comparison run
        <select
          value={comparison?.id ?? ""}
          onChange={(event) => onCompare(event.target.value)}
        >
          <option value="">Choose another retained run</option>
          {model.runs
            .filter((run) => run.id !== selected.id)
            .map((run) => (
              <option key={run.id} value={run.id}>
                {digestLabel(run.id)} —{" "}
                {field(run.raw, "status") ?? "status not recorded"}
                {needsReconciliation(run.raw) ? "; reconciliation required" : ""}
              </option>
            ))}
        </select>
      </label>
      {comparison && (
        <div className="table-scroll">
          <table>
            <caption>
              Selected {digestLabel(selected.id)} compared with{" "}
              {digestLabel(comparison.id)}. Highlighted rows differ.
            </caption>
            <thead>
              <tr>
                <th scope="col">Field</th>
                <th scope="col">Selected run</th>
                <th scope="col">Comparison run</th>
              </tr>
            </thead>
            <tbody>
              {comparisonRows(selected, comparison).map((row) => (
                <tr
                  key={row.label}
                  className={row.different ? "comparison-difference" : ""}
                >
                  <th scope="row">{row.label}</th>
                  <td>{row.left}</td>
                  <td>{row.right}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="small-copy">
        This comparison starts no work. Matching specifications do not establish
        identical execution, and development metrics do not establish
        confirmation performance.
      </p>
    </details>
  );
}
