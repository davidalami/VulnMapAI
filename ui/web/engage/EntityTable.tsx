// Accessible list/table alternative to the graph (spec 5.2, 15.2). Same data, same
// filters and search, same selection and inspector.

import { useMemo, useState } from "react";
import { ENTITY_KINDS, SEVERITIES, type GraphNode } from "../../shared/contracts.ts";
import { Icon, KIND_ICON } from "../icons.tsx";
import { Button, RemediationChip, SeverityChip, ValidationChip, EvidenceStateChips, DispositionChip } from "../ui.tsx";
import { useEngage } from "./engage-store.ts";
import { KIND_LABEL, presentNode } from "./entity-presenters.ts";
import { useGraphDerived } from "./GraphCanvas.tsx";
import { attributeOwners } from "./graph-model.ts";

const PAGE = 100;

function StateCell({ node }: { node: GraphNode }) {
  const e = node.entity;
  if (e.kind === "finding") {
    return <span className="kit-row-wrap" style={{ gap: 4 }}><SeverityChip severity={e.severity} /><ValidationChip state={e.validation} /><RemediationChip state={e.remediationStatus} /><DispositionChip state={e.disposition} /></span>;
  }
  if (e.kind === "remediation") return <RemediationChip state={e.status} />;
  if (e.kind === "evidence") return <span className="kit-row-wrap" style={{ gap: 4 }}><EvidenceStateChips review={e.reviewState} redaction={e.redaction.state} available={e.available} /></span>;
  return <span className="kit-muted">—</span>;
}

export function EntityTable() {
  const graph = useEngage((s) => s.graph);
  const selection = useEngage((s) => s.selection);
  const search = useEngage((s) => s.search);
  const { visibility, matches } = useGraphDerived();
  const [page, setPage] = useState(0);
  const owners = useMemo(() => (graph ? attributeOwners(graph.nodes, graph.edges) : new Map<string, string | null>()), [graph]);

  const rows = useMemo(() => {
    if (!graph) return [];
    const kindIndex = new Map(ENTITY_KINDS.map((k, i) => [k, i]));
    // Scan records and findings are attributes of a node, not separate branches, but the table is
    // the complete list, so it still lists them — under the node whose Overview shows them.
    return graph.nodes
      .filter((n) => !visibility?.hiddenByFilter.has(n.id) && (!matches || matches.has(n.id)))
      .sort((a, b) => (owners.get(a.id) ?? a.id).localeCompare(owners.get(b.id) ?? b.id)
        || kindIndex.get(a.entityKind)! - kindIndex.get(b.entityKind)!
        || (a.entity.kind === "finding" && b.entity.kind === "finding" ? SEVERITIES.indexOf(a.entity.severity) - SEVERITIES.indexOf(b.entity.severity) : 0)
        || a.label.localeCompare(b.label, undefined, { numeric: true }));
  }, [graph, visibility, matches, owners]);

  if (!graph) return null;
  const labels = new Map(graph.nodes.map((n) => [n.id, n.label]));
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const current = Math.min(page, pages - 1);
  const shown = rows.slice(current * PAGE, current * PAGE + PAGE);

  return (
    <div className="eg-table-wrap">
      <div className="eg-table-head">
        <h2>Entities</h2>
        <span className="kit-secondary kit-small" role="status">
          {rows.length} of {graph.nodes.length} entities{search.trim() ? ` matching “${search.trim()}”` : ""}. Select a row to inspect it.
        </span>
      </div>
      <div className="eg-table-scroll">
        <table className="kit-table" aria-label="Engagement entities">
          <thead>
            <tr><th scope="col">Kind</th><th scope="col">Entity</th><th scope="col">Summary</th><th scope="col">State</th><th scope="col">Below</th></tr>
          </thead>
          <tbody>
            {shown.map((n) => {
              const p = presentNode(n);
              const parentId = owners.get(n.id) ?? null;
              const selected = selection.includes(n.id);
              return (
                <tr key={n.id} aria-selected={selected}>
                  <td><span className="kit-row" style={{ gap: 6 }}><Icon name={KIND_ICON[n.entityKind]} size={15} />{KIND_LABEL[n.entityKind]}</span></td>
                  <td style={{ maxWidth: 360 }}>
                    <button type="button" className="eg-rowbtn" aria-pressed={selected}
                      onClick={(e) => (e.ctrlKey || e.metaKey || e.shiftKey ? useEngage.getState().toggleSelect(n.id) : useEngage.getState().select([n.id], { tab: "overview" }))}>
                      {n.label}
                    </button>
                  </td>
                  <td className="kit-secondary">{p.subtitle}</td>
                  <td><StateCell node={n} /></td>
                  <td className="kit-secondary">{parentId ? labels.get(parentId) : <span className="kit-muted">root</span>}</td>
                </tr>
              );
            })}
            {shown.length === 0 ? <tr><td colSpan={5} className="kit-muted">No entities match the current filters and search.</td></tr> : null}
          </tbody>
        </table>
      </div>
      {pages > 1 ? (
        <div className="eg-table-foot">
          <Button small icon="chevron-left" disabled={current === 0} onClick={() => setPage(current - 1)}>Previous</Button>
          <span className="kit-small kit-secondary">Page {current + 1} of {pages}</span>
          <Button small disabled={current >= pages - 1} onClick={() => setPage(current + 1)}>Next</Button>
        </div>
      ) : null}
    </div>
  );
}
