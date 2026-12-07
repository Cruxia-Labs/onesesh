import { useMemo } from "react";
import { digestLabel } from "./model.ts";
import {
  nodeKey,
  projectRelationships,
  relationshipsFor,
  type Relationship,
  type RelationshipKind,
} from "./relationships.ts";
import type { Entity, ReadModel, Selection } from "./types.ts";

const labels: Record<RelationshipKind, [string, string]> = {
  question_branch: ["Branch", "Question"],
  branch_parent: ["Parent branch", "Child branch"],
  branch_record: ["Record", "Branch membership"],
  run_branch: ["Branch", "Run"],
  model_parent: ["Parent model", "Child model"],
  model_producer: ["Producing run", "Produced model"],
  run_input_model: ["Input model", "Used by run"],
  record_dependency: ["Declared dependency", "Referenced by"],
  record_revision: ["Revises", "Revised by"],
  record_evidence: ["Evidence", "Cited by"],
  evaluation_model: ["Evaluated model", "Evaluation"],
  evaluation_execution: ["Evaluation run", "Evaluation"],
};

/** Navigation over bounded declared metadata; no fetch, mutation or scientific inference. */
export function RelationshipsView({ model, selected, onSelect }: {
  model: ReadModel;
  selected: Entity;
  onSelect: (selection: Selection) => void;
}) {
  const result = useMemo(() => {
    try {
      const projection = projectRelationships(model);
      const nodes = new Map(projection.nodes.map((node) => [nodeKey(node.ref), node]));
      return { projection, nodes, error: null };
    }
    catch { return { projection: null, nodes: null, error: "Relationships could not be projected within the supported contract and size limits. Recorded fields and authorized evidence remain available." }; }
  }, [model]);
  if (!result.projection) return <section className="relationship-view" aria-label="Recorded relationships">
    <h3>Recorded relationships</h3><p className="notice">{result.error}</p>
  </section>;
  const projection = result.projection;
  const selectedRef = { kind: selected.kind, id: selected.id };
  const related = relationshipsFor(projection, selectedRef);
  const links: { edge: Relationship; incoming: boolean }[] = [
    ...related.outgoing.map((edge) => ({ edge, incoming: false })),
    ...related.incoming.map((edge) => ({ edge, incoming: true })),
  ].filter(({ edge }) => edge.from.kind !== "evidence" && edge.to.kind !== "evidence");
  const issues = projection.issues.filter((issue) => issue.source && nodeKey(issue.source) === nodeKey(selectedRef));
  return <section className="relationship-view" aria-label="Recorded relationships">
    <h3>Recorded relationships</h3>
    <p className="small-copy">Declared links, not automatic claims of support or disproof. Evidence is shown in the reader below.</p>
    {!links.length && <p className="empty-inline">No entity relationship can be shown from this snapshot.</p>}
    {!!links.length && <ul className="relationship-list">
      {links.map(({ edge, incoming }) => {
        const target = incoming ? edge.from : edge.to;
        const node = result.nodes?.get(nodeKey(target));
        const label = node?.label ?? target.id;
        const shortLabel = label.length > 160 ? `${label.slice(0, 160)}…` : label;
        return <li key={`${edge.id}:${incoming}`}>
          <span className="relationship-kind">{labels[edge.kind][incoming ? 1 : 0]}</span>
          <button className="entity-button" disabled={!node?.selectable || target.kind === "evidence"}
            onClick={() => { if (node?.selectable && target.kind !== "evidence") onSelect({ kind: target.kind, id: target.id }); }}>
            <span>{shortLabel}</span><small>{digestLabel(target.id)}</small>
          </button>
          {edge.provenance.membership === "inherited" && <p className="small-copy">Inherited branch membership; original ownership is preserved.</p>}
          {edge.status !== "resolved" && <p className="notice">This relationship is {edge.status}; it is not a verified unique binding.</p>}
          {edge.provenance.binding?.currentConflict && <p className="notice">Historical provenance is retained. The producing outcome is not currently verified here as completed, accepted and settled without reconciliation.</p>}
          {node?.recordKind === "contradiction" && <p className="small-copy">This is a contradiction record. Read its statement for the specific claim being challenged.</p>}
          {node?.needsReassessment && <p className="small-copy">Needs reassessment; not automatically false.</p>}
          <details><summary>Link source</summary><p className="small-copy">{edge.provenance.source.kind} {digestLabel(edge.provenance.source.id)}: {edge.provenance.field}</p></details>
        </li>;
      })}
    </ul>}
    {!!issues.length && <details className="relationship-issues">
      <summary>{issues.length} relationship issue{issues.length === 1 ? "" : "s"}</summary>
      <ul>{issues.map((issue, index) => <li key={`${issue.code}:${issue.field}:${index}`}>{issue.message} <span className="small-copy">({issue.field})</span></li>)}</ul>
    </details>}
  </section>;
}
