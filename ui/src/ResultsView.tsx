import { arrayShape, metricValue, parseEvidenceSummary } from "./results.ts";
import type { Evidence, Selection } from "./types.ts";

export function ResultsView({
  evidence,
  onSelect,
  available,
}: {
  evidence: Evidence;
  onSelect?: (selection: Selection) => void;
  available?: { runs: ReadonlySet<string>; models: ReadonlySet<string> };
}) {
  const result = parseEvidenceSummary(evidence);
  if (!result) return null;
  return (
    <section className="result-summary" aria-label="Evidence summary">
      <h3>
        {result.kind === "arrays"
          ? "Array summary"
          : result.source === "acceptance-claim"
            ? "Evaluation envelope (acceptance unverified)"
            : result.source === "release-claim"
              ? "Metric summary (release unverified)"
              : "Evaluation result"}
      </h3>
      <dl className="result-context">
        <div>
          <dt>Split</dt>
          <dd>{result.split ?? "Not recorded"}</dd>
        </div>
        <div>
          <dt>Purpose</dt>
          <dd>{result.purpose ?? "Not recorded"}</dd>
        </div>
        {result.kind === "evaluation" && (
          <>
            <div>
              <dt>Execution</dt>
              <dd>
                {onSelect && available?.runs.has(result.executionId) ? (
                  <button
                    type="button"
                    className="quiet"
                    aria-label={`Select execution ${result.executionId}`}
                    onClick={() =>
                      onSelect({ kind: "run", id: result.executionId })
                    }
                  >
                    {result.executionId}
                  </button>
                ) : (
                  result.executionId
                )}
              </dd>
            </div>
            <div>
              <dt>Model</dt>
              <dd>
                {onSelect && available?.models.has(result.modelId) ? (
                  <button
                    type="button"
                    className="quiet"
                    aria-label={`Select model ${result.modelId}`}
                    onClick={() =>
                      onSelect({ kind: "model", id: result.modelId })
                    }
                  >
                    {result.modelId}
                  </button>
                ) : (
                  result.modelId
                )}
              </dd>
            </div>
            <div>
              <dt>Checker digest</dt>
              <dd>{result.checkerDigest}</dd>
            </div>
            {result.dataDigest && (
              <div>
                <dt>Data digest</dt>
                <dd>{result.dataDigest}</dd>
              </div>
            )}
          </>
        )}
      </dl>
      {result.warnings.map((warning) => (
        <p className="result-warning" key={warning}>
          {warning}
        </p>
      ))}
      {result.kind === "evaluation" ? (
        <>
          {result.releaseScope && (
            <p className="result-warning">
              Release scope: {result.releaseScope}
            </p>
          )}
          {result.metrics.length > 0 ? (
            <div className="result-table-wrap">
              <table className="result-metrics">
                <caption>Recorded metric values</caption>
                <thead>
                  <tr>
                    <th scope="col">Metric</th>
                    <th scope="col">Value</th>
                  </tr>
                </thead>
                <tbody>
                  {result.metrics.map((metric) => (
                    <tr key={metric.name}>
                      <th scope="row">{metric.name}</th>
                      <td>{metricValue(metric.value)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p>No metric values were recorded.</p>
          )}
          <div className="result-limits">
            <h4>Claim limitations</h4>
            <ul>
              {result.limitations.map((limitation, index) => (
                <li key={`${index}:${limitation}`}>{limitation}</li>
              ))}
            </ul>
          </div>
          {result.failures === null ? (
            <p>Failures are not included in this summary.</p>
          ) : result.failures.length > 0 ? (
            <div className="result-limits">
              <h4>Recorded failures</h4>
              <ul>
                {result.failures.map((failure, index) => (
                  <li key={`${index}:${failure}`}>{failure}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p>No failures were recorded in this result.</p>
          )}
        </>
      ) : (
        <>
          <p>Stored array identities and dimensions.</p>
          <div className="result-table-wrap">
            <table className="result-arrays">
              <caption>Array metadata</caption>
              <thead>
                <tr>
                  <th scope="col">Array</th>
                  <th scope="col">Shape</th>
                  <th scope="col">Type</th>
                  <th scope="col">Digest</th>
                </tr>
              </thead>
              <tbody>
                {result.arrays.map((array) => (
                  <tr key={array.name}>
                    <th scope="row">{array.name}</th>
                    <td>{arrayShape(array.shape)}</td>
                    <td>{array.dtype}</td>
                    <td>{array.sha256}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
