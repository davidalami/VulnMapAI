// Left tool rail and its panels: add, select, search, filter, layout, fit, legend, undo/redo.

import { useEffect, useMemo, useRef } from "react";
import { ENTITY_KINDS, REMEDIATION_STATES, SEVERITIES, VALIDATION_STATES, type EntityKind, type GraphNode } from "../../shared/contracts.ts";
import { useApp } from "../app-store.ts";
import { Icon, KIND_ICON, SEVERITY_ICON } from "../icons.tsx";
import { titleCase } from "../format.ts";
import { Button, CheckGroup, cx, IconButton, RemediationChip, SeverityChip, ValidationChip } from "../ui.tsx";
import { useEngage } from "./engage-store.ts";
import { KIND_LABEL, KIND_PLURAL } from "./entity-presenters.ts";
import { useGraphDerived } from "./GraphCanvas.tsx";
import { activeFilterCount, attributeOwners, CANVAS_KINDS, canvasNodes, DEFAULT_FILTERS, isCanvasKind, searchNodes } from "./graph-model.ts";
import { useGraphView } from "./graph-view-store.ts";

function RailButton({ icon, label, badge, ...rest }: { icon: Parameters<typeof IconButton>[0]["icon"]; label: string; badge?: number } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <span className="eg-rail__item">
      <IconButton icon={icon} label={label} size={18} {...rest} />
      {badge ? <span className="eg-rail__badge" aria-hidden="true">{badge}</span> : null}
    </span>
  );
}

/** Reveal a node that is hidden below collapsed ancestors, then select and centre it. */
export function revealAndSelect(node: GraphNode) {
  const view = useGraphView.getState();
  const graph = useEngage.getState().graph;
  // A record the canvas does not draw (a finding, an observation) is shown in the inspector, and
  // the canvas centres on the node whose Overview carries it, so the view does not jump nowhere.
  const drawn = isCanvasKind(node.entityKind);
  const target = drawn || !graph ? node.id : attributeOwners(graph.nodes, graph.edges).get(node.id) ?? node.id;
  const h = view.hierarchy;
  if (h) {
    const ancestors = new Set<string>();
    for (let p = h.parent.get(target); p; p = h.parent.get(p)) ancestors.add(p);
    const stillCollapsed = view.collapsed.filter((id) => !ancestors.has(id));
    if (stillCollapsed.length !== view.collapsed.length) view.setCollapsed(stillCollapsed, "Expand to search result");
  }
  useEngage.getState().select([node.id], { focus: true });
  // The selected record is not on the canvas, so centre its owner instead of the missing node.
  if (!drawn && target !== node.id) useEngage.getState().focusNodes([target]);
}

function SearchPanel() {
  const graph = useEngage((s) => s.graph);
  const search = useEngage((s) => s.search);
  const { visibility } = useGraphDerived();
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => { input.current?.focus(); }, []);
  const results = useMemo(() => (graph ? searchNodes(graph.nodes, search) : []), [graph, search]);
  const assets = useMemo(() => new Map((graph?.nodes ?? []).filter((n) => n.entity.kind === "asset").map((n) => [n.entityId, n.label])), [graph]);
  const owners = useMemo(() => (graph ? attributeOwners(graph.nodes, graph.edges) : new Map<string, string | null>()), [graph]);
  const labels = useMemo(() => new Map((graph?.nodes ?? []).map((n) => [n.id, n.label])), [graph]);
  return (
    <div className="eg-panel kit-panel" role="search" aria-label="Search the graph">
      <div className="eg-panel__head"><h3>Search</h3><IconButton icon="x" label="Close search" onClick={() => useEngage.getState().setPanel(null)} /></div>
      <div className="eg-panel__body">
        <input
          ref={input} className="kit-input" type="search" value={search} placeholder="Label, identifier, asset, finding title, CVE…"
          aria-label="Search entities" onChange={(e) => useEngage.getState().setSearch(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && results[0]) revealAndSelect(results[0]); }}
        />
        <p className="kit-small kit-muted" role="status" style={{ margin: "8px 0" }}>
          {search.trim() ? `${results.length} match${results.length === 1 ? "" : "es"} — selected in the inspector` : "Matches are highlighted; everything else is dimmed."}
        </p>
        <ul className="eg-results">
          {results.slice(0, 60).map((n) => {
            const assetId = "assetId" in n.entity ? n.entity.assetId : null;
            const assetLabel = assetId ? assets.get(assetId) ?? null : null;
            const hidden = visibility?.hiddenByFilter.has(n.id) ? "hidden by filters" : visibility?.hiddenByCollapse.has(n.id) ? "in a collapsed branch" : null;
            const owner = isCanvasKind(n.entityKind) ? null : owners.get(n.id) ?? null;
            const ownerLabel = owner ? labels.get(owner) ?? null : null;
            // An attribute record is not a peer of its owner: say where its section is shown.
            const where = ownerLabel ? (ownerLabel === assetLabel ? `on ${ownerLabel}` : `in the Overview of ${ownerLabel}`)
              : assetLabel ? `on ${assetLabel}` : null;
            return (
              <li key={n.id}>
                <button type="button" className="eg-result" onClick={() => revealAndSelect(n)}>
                  <Icon name={KIND_ICON[n.entityKind]} size={15} />
                  <span className="kit-grow">
                    <span className="eg-result__label">{n.label}</span>
                    <span className="eg-result__meta">{KIND_LABEL[n.entityKind]}{where ? ` · ${where}` : ""}{hidden ? ` · ${hidden}` : ""}</span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
        {results.length > 60 ? <p className="kit-small kit-muted">Showing the first 60 matches. Refine the search to narrow it down.</p> : null}
      </div>
    </div>
  );
}

function FilterPanel() {
  const graph = useEngage((s) => s.graph);
  const filters = useEngage((s) => s.filters);
  const { visibility } = useGraphDerived();
  const set = useEngage.getState().setFilters;
  const drawn = graph ? canvasNodes(graph.nodes) : [];
  const total = drawn.length;
  // Only the kinds the canvas draws can be filtered; a finding's state is shown on its own node.
  const kinds = useMemo(() => CANVAS_KINDS.filter((k) => drawn.some((n) => n.entityKind === k)), [drawn]);
  const shownKinds = kinds.length ? kinds : CANVAS_KINDS;
  return (
    <div className="eg-panel kit-panel" role="region" aria-label="Filter the graph">
      <div className="eg-panel__head"><h3>Filter</h3><IconButton icon="x" label="Close filters" onClick={() => useEngage.getState().setPanel(null)} /></div>
      <div className="eg-panel__body kit-stack">
        <p className="kit-small kit-secondary" role="status">
          Showing <strong>{visibility?.visible.size ?? 0}</strong> of {total} nodes.
          {visibility && visibility.hiddenByFilter.size > 0 ? ` ${visibility.hiddenByFilter.size} hidden by filters.` : ""}
          {" "}Filters change what is drawn, never the assessment data or a report&apos;s scope.
        </p>
        <CheckGroup legend="Entity kind" options={shownKinds} value={filters.kinds} onChange={(next) => set({ ...filters, kinds: next })}
          render={(k: EntityKind) => <span className="kit-row" style={{ gap: 4 }}><Icon name={KIND_ICON[k]} size={13} />{KIND_PLURAL[k]}</span>} />
        <p className="kit-small kit-muted">Finding state filters narrow the table view; findings are shown inside the node they were matched to.</p>
        <CheckGroup legend="Finding severity" options={SEVERITIES} value={filters.severities} onChange={(severities) => set({ ...filters, severities })}
          render={(s) => <span className="kit-row" style={{ gap: 4 }}><Icon name={SEVERITY_ICON[s]} size={13} />{titleCase(s)}</span>} />
        <CheckGroup legend="Finding validation" options={VALIDATION_STATES} value={filters.validation} onChange={(validation) => set({ ...filters, validation })} />
        <CheckGroup legend="Remediation status" options={REMEDIATION_STATES} value={filters.remediation} onChange={(remediation) => set({ ...filters, remediation })} />
        <div><Button small onClick={() => set(DEFAULT_FILTERS)} disabled={activeFilterCount(filters) === 0}>Reset filters</Button></div>
      </div>
    </div>
  );
}

function LayoutPanel() {
  const direction = useGraphView((s) => s.direction);
  const pinned = useGraphView((s) => s.pinned);
  const collapsed = useGraphView((s) => s.collapsed);
  const hierarchy = useGraphView((s) => s.hierarchy);
  const busy = useGraphView((s) => s.layoutBusy);
  const minimap = useEngage((s) => s.minimap);
  const selection = useEngage((s) => s.selection);
  const view = useGraphView.getState();
  const collapsible = hierarchy ? [...hierarchy.children.keys()].filter((id) => hierarchy.parent.get(id) !== null) : [];
  return (
    <div className="eg-panel kit-panel" role="region" aria-label="Layout">
      <div className="eg-panel__head"><h3>Layout</h3><IconButton icon="x" label="Close layout" onClick={() => useEngage.getState().setPanel(null)} /></div>
      <div className="eg-panel__body kit-stack">
        <div className="kit-stack-sm">
          <Button icon="layout" busy={busy} onClick={() => { void view.relayout(); }}>Re-layout graph</Button>
          <p className="kit-small kit-muted">Layered, root-oriented. Pinned nodes stay where they are. New results only rearrange the branch they belong to.</p>
        </div>
        <fieldset className="kit-fieldset">
          <legend>Direction</legend>
          <div className="kit-row">
            <label className="kit-check"><input type="radio" name="eg-direction" checked={direction === "DOWN"} onChange={() => { void view.setDirection("DOWN"); }} />Top to bottom</label>
            <label className="kit-check"><input type="radio" name="eg-direction" checked={direction === "RIGHT"} onChange={() => { void view.setDirection("RIGHT"); }} />Left to right</label>
          </div>
        </fieldset>
        <div className="kit-row-wrap">
          <Button small icon="chevron-up" disabled={collapsible.every((id) => collapsed.includes(id))} onClick={() => view.setCollapsed([...new Set([...collapsed, ...collapsible])], "Collapse all branches")}>Collapse all</Button>
          <Button small icon="chevron-down" disabled={collapsed.length === 0} onClick={() => view.setCollapsed([], "Expand all branches")}>Expand all</Button>
          <Button small icon="pin" disabled={pinned.length === 0} onClick={() => view.setPinned(pinned, false)}>Unpin all ({pinned.length})</Button>
        </div>
        <div className="kit-row-wrap">
          <Button small icon="fit" onClick={() => useGraphView.setState((s) => ({ fitRequest: s.fitRequest + 1 }))}>Fit graph</Button>
          <Button small icon="crosshair" disabled={selection.length === 0} onClick={() => useEngage.getState().focusNodes(selection)}>Fit selection</Button>
        </div>
        <label className="kit-check"><input type="checkbox" checked={minimap} onChange={(e) => useEngage.getState().setMinimap(e.target.checked)} />Show minimap</label>
      </div>
    </div>
  );
}

function LegendPanel() {
  return (
    <div className="eg-panel kit-panel" role="region" aria-label="Legend">
      <div className="eg-panel__head"><h3>Legend</h3><IconButton icon="x" label="Close legend" onClick={() => useEngage.getState().setPanel(null)} /></div>
      <div className="eg-panel__body kit-stack">
        <div>
          <h4>Nodes</h4>
          <ul className="eg-legend">{CANVAS_KINDS.map((k) => <li key={k}><Icon name={KIND_ICON[k]} size={15} />{KIND_LABEL[k]}</li>)}</ul>
          <p className="kit-small kit-muted" style={{ marginTop: 6 }}>A target exposes services, and a service exposes the technology and endpoints found on it. Scan output, findings, evidence and remediation are attributes of a node: they are shown in its Overview, not drawn as branches.</p>
        </div>
        <div>
          <h4>Finding severity</h4>
          <div className="kit-row-wrap" style={{ marginTop: 6 }}>{SEVERITIES.map((s) => <SeverityChip key={s} severity={s} />)}</div>
          <p className="kit-small kit-muted" style={{ marginTop: 6 }}>Severity is shown as a word and a shape. It is separate from validation: a high-severity finding can still be unreviewed.</p>
        </div>
        <div>
          <h4>Validation and remediation</h4>
          <div className="kit-row-wrap" style={{ marginTop: 6 }}>{VALIDATION_STATES.map((s) => <ValidationChip key={s} state={s} />)}</div>
          <div className="kit-row-wrap" style={{ marginTop: 6 }}>{REMEDIATION_STATES.map((s) => <RemediationChip key={s} state={s} />)}</div>
        </div>
        <div>
          <h4>Relationships</h4>
          <ul className="eg-legend">
            <li><span className="eg-legend__edge" />Arrow points in the direction of the relationship. Point at an edge to see its name.</li>
            <li><span className="eg-legend__edge eg-legend__edge--contradicts" />Contradicting evidence (dashed)</li>
            <li><Icon name="pin" size={15} />Pinned position</li>
            <li><span className="eg-legend__count">+3</span>Collapsed branch with hidden entities</li>
          </ul>
        </div>
      </div>
    </div>
  );
}

export function GraphToolbar() {
  const panel = useEngage((s) => s.panel);
  const selectMode = useEngage((s) => s.selectMode);
  const viewMode = useEngage((s) => s.viewMode);
  const filters = useEngage((s) => s.filters);
  const search = useEngage((s) => s.search);
  const inspectorOpen = useEngage((s) => s.inspectorOpen);
  const past = useGraphView((s) => s.past);
  const future = useGraphView((s) => s.future);
  const permissions = useApp((s) => s.permissions);
  const engage = useEngage.getState();
  const view = useGraphView.getState();
  const graphOnly = viewMode !== "graph";
  const filterCount = activeFilterCount(filters);

  return (
    <>
      <nav className="eg-rail" aria-label="Graph tools">
        <RailButton icon="plus" label="Add target" onClick={() => engage.openDialog({ type: "add-target" })}
          disabled={!permissions.includes("asset.add")} title={permissions.includes("asset.add") ? "Add target" : "Your role is not permitted to add targets"} />
        <RailButton icon="upload" label="Import results" onClick={() => engage.openDialog({ type: "import" })}
          disabled={!permissions.includes("import.run")} title={permissions.includes("import.run") ? "Import results" : "Your role is not permitted to import results"} />
        <span className="eg-rail__sep" role="separator" />
        <RailButton icon="cursor" label={selectMode ? "Selection box: on (drag to select)" : "Selection box: off (drag to pan)"} aria-pressed={selectMode} disabled={graphOnly} onClick={() => engage.setSelectMode(!selectMode)} />
        <RailButton icon="search" label="Search" aria-expanded={panel === "search"} badge={search.trim() ? 1 : 0} onClick={() => engage.setPanel("search")} />
        <RailButton icon="filter" label="Filter" aria-expanded={panel === "filter"} badge={filterCount} onClick={() => engage.setPanel("filter")} />
        <RailButton icon="layout" label="Layout" aria-expanded={panel === "layout"} disabled={graphOnly} onClick={() => engage.setPanel("layout")} />
        <RailButton icon="fit" label="Fit graph" disabled={graphOnly} onClick={() => useGraphView.setState((s) => ({ fitRequest: s.fitRequest + 1 }))} />
        <span className="eg-rail__sep" role="separator" />
        <RailButton icon="undo" label={past.length ? `Undo: ${past[past.length - 1].label} (Ctrl+Z)` : "Nothing to undo"} disabled={past.length === 0} onClick={view.undo} />
        <RailButton icon="redo" label={future.length ? `Redo: ${future[future.length - 1].label} (Ctrl+Shift+Z)` : "Nothing to redo"} disabled={future.length === 0} onClick={view.redo} />
        <span className="eg-rail__sep" role="separator" />
        <RailButton icon={viewMode === "graph" ? "table" : "graph"} label={viewMode === "graph" ? "Show as table (accessible list)" : "Show as graph"} onClick={() => engage.setViewMode(viewMode === "graph" ? "table" : "graph")} />
        <RailButton icon="legend" label="Legend" aria-expanded={panel === "legend"} onClick={() => engage.setPanel("legend")} />
        <span className="eg-rail__spacer" />
        <RailButton icon="download" label="Export" onClick={() => engage.openDialog({ type: "export" })} />
        <RailButton icon="panel" label={inspectorOpen ? "Hide inspector" : "Show inspector"} aria-pressed={inspectorOpen} onClick={() => engage.setInspectorOpen(!inspectorOpen)} />
      </nav>
      <div className={cx("eg-panel-slot", panel && "is-open")}>
        {panel === "search" ? <SearchPanel /> : panel === "filter" ? <FilterPanel /> : panel === "layout" ? <LayoutPanel /> : panel === "legend" ? <LegendPanel /> : null}
      </div>
    </>
  );
}
