// Graph canvas: a view adapter from the committed read model + per-user view state to
// React Flow. Domain entities never take a library-specific shape outside this file.

import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import {
  applyNodeChanges, Background, BackgroundVariant, MarkerType, MiniMap, ReactFlow, useReactFlow,
  type Edge, type NodeChange, type Viewport,
} from "@xyflow/react";
import { RELATIONSHIP_SCHEMA, type GraphNode } from "../../shared/contracts.ts";
import { useApp } from "../app-store.ts";
import { cx, EmptyState, Button } from "../ui.tsx";
import { presentNode } from "./entity-presenters.ts";
import { assetScanningFor, useEngage } from "./engage-store.ts";
import { GraphNodeComponent, type EngageNode } from "./GraphNode.tsx";
import { NODE_H, NODE_W } from "./graph-layout.ts";
import { computeVisibility, searchNodes, canvasNodes, type Visibility } from "./graph-model.ts";
import { useGraphView } from "./graph-view-store.ts";

const nodeTypes = { entity: GraphNodeComponent };

function flagFor(node: GraphNode): EngageNode["data"]["flag"] {
  const e = node.entity;
  if (e.kind === "evidence") return !e.available ? "unavailable" : e.reviewState === "restricted" ? "restricted" : e.redaction.state === "required" ? "redaction" : null;
  if (e.kind === "finding" && e.remediationStatus === "resolved") return "resolved";
  if (e.kind === "remediation" && e.status === "resolved") return "resolved";
  return null;
}

/** Visibility and search matches, shared by the canvas, the table and the status bar. */
export function useGraphDerived(): { visibility: Visibility | null; matches: Set<string> | null } {
  const graph = useEngage((s) => s.graph);
  const filters = useEngage((s) => s.filters);
  const search = useEngage((s) => s.search);
  const hierarchy = useGraphView((s) => s.hierarchy);
  const collapsed = useGraphView((s) => s.collapsed);
  const visibility = useMemo(
    () => (graph && hierarchy ? computeVisibility(graph.nodes, hierarchy, collapsed, filters) : null),
    [graph, hierarchy, collapsed, filters],
  );
  const matches = useMemo(() => (graph && search.trim() ? new Set(searchNodes(graph.nodes, search).map((n) => n.id)) : null), [graph, search]);
  return { visibility, matches };
}

export function GraphCanvas() {
  const graph = useEngage((s) => s.graph);
  const discoveries = useEngage((s) => s.discoveries);
  const scans = useEngage((s) => s.scans);
  const selection = useEngage((s) => s.selection);
  const selectMode = useEngage((s) => s.selectMode);
  const minimap = useEngage((s) => s.minimap);
  const focusRequest = useEngage((s) => s.focusRequest);
  const theme = useApp((s) => s.theme);
  const canAdd = useApp((s) => s.permissions.includes("asset.add"));
  const hierarchy = useGraphView((s) => s.hierarchy);
  const positions = useGraphView((s) => s.positions);
  const pinned = useGraphView((s) => s.pinned);
  const collapsed = useGraphView((s) => s.collapsed);
  const direction = useGraphView((s) => s.direction);
  const savedViewport = useGraphView((s) => s.viewport);
  const loaded = useGraphView((s) => s.loaded);
  const fitRequest = useGraphView((s) => s.fitRequest);
  const { visibility, matches } = useGraphDerived();
  const rf = useReactFlow();
  const wrapper = useRef<HTMLDivElement>(null);

  // ---- read model -> renderer nodes
  const model = useMemo<EngageNode[]>(() => {
    if (!graph || !hierarchy || !visibility) return [];
    const pinnedSet = new Set(pinned);
    const collapsedSet = new Set(collapsed);
    const selected = new Set(selection);
    const out: EngageNode[] = [];
    for (const node of canvasNodes(graph.nodes)) {
      const position = positions[node.id];
      if (!visibility.visible.has(node.id) || !position) continue;
      const present = presentNode(node, {
        assetScanning: node.entityKind === "asset" && assetScanningFor(node.id, discoveries, scans),
      });
      out.push({
        id: node.id,
        type: "entity",
        position,
        width: NODE_W,
        height: NODE_H,
        selected: selected.has(node.id),
        ariaLabel: `${present.ariaLabel}${collapsedSet.has(node.id) ? `, collapsed, ${visibility.hiddenChildren.get(node.id) ?? 0} hidden` : ""}`,
        data: {
          present, direction,
          pinned: pinnedSet.has(node.id),
          collapsed: collapsedSet.has(node.id),
          childCount: hierarchy.children.get(node.id)?.length ?? 0,
          hiddenCount: visibility.hiddenChildren.get(node.id) ?? 0,
          dim: !!matches && !matches.has(node.id),
          match: !!matches && matches.has(node.id),
          noteCount: node.noteCount,
          flag: flagFor(node),
        },
      });
    }
    return out;
  }, [graph, discoveries, scans, hierarchy, visibility, positions, pinned, collapsed, selection, direction, matches]);

  const edges = useMemo<Edge[]>(() => {
    if (!hierarchy || !visibility) return [];
    const out: Edge[] = [];
    for (const ve of hierarchy.visualEdges) {
      if (!visibility.visible.has(ve.parent) || !visibility.visible.has(ve.child)) continue;
      if (!positions[ve.parent] || !positions[ve.child]) continue;
      const rule = RELATIONSHIP_SCHEMA[ve.edge.relationship];
      const dim = !!matches && !(matches.has(ve.parent) && matches.has(ve.child));
      const marker = { type: MarkerType.ArrowClosed, width: 16, height: 16, color: ve.edge.relationship === "contradicts" ? "var(--kit-danger)" : "var(--kit-border-strong)" };
      out.push({
        id: ve.id,
        source: ve.parent,
        target: ve.child,
        type: "straight",
        label: rule.label,
        // The arrow always points in the semantic direction, even when the layout reads the other way.
        ...(rule.hierarchy === "reverse" ? { markerStart: marker } : { markerEnd: marker }),
        className: cx("eg-edge", `eg-edge--${ve.edge.relationship}`, dim && "is-dim"),
        // A thin line is hard to point at, and pointing at it reveals the relationship label.
        interactionWidth: 18,
        selectable: false,
        focusable: false,
        ariaLabel: `${ve.edge.relationship}`,
      });
    }
    return out;
  }, [hierarchy, visibility, positions, matches]);

  // ---- local renderer state, kept in step with the model
  const [nodes, setNodes] = useState<EngageNode[]>([]);
  useEffect(() => {
    setNodes((prev) => {
      const prevById = new Map(prev.map((n) => [n.id, n]));
      return model.map((m) => {
        const p = prevById.get(m.id);
        return p ? { ...p, ...m, measured: p.measured } : m;
      });
    });
  }, [model]);

  const onNodesChange = useCallback((changes: NodeChange<EngageNode>[]) => {
    setNodes((prev) => applyNodeChanges(changes, prev));
    // Finished moves (drag end or keyboard nudge) become undoable view edits and pin the node.
    const moves: Record<string, { x: number; y: number }> = {};
    let selectionChanged = false;
    for (const c of changes) {
      if (c.type === "position" && c.dragging === false && c.position) moves[c.id] = { x: Math.round(c.position.x), y: Math.round(c.position.y) };
      if (c.type === "select") selectionChanged = true;
    }
    if (Object.keys(moves).length) {
      const current = useGraphView.getState().positions;
      const changed = Object.fromEntries(Object.entries(moves).filter(([id, p]) => !current[id] || current[id].x !== p.x || current[id].y !== p.y));
      if (Object.keys(changed).length) useGraphView.getState().moveNodes(changed);
    }
    if (selectionChanged) {
      const store = useEngage.getState();
      const next = new Set(store.selection);
      for (const c of changes) if (c.type === "select") { if (c.selected) next.add(c.id); else next.delete(c.id); }
      store.select([...next]);
    }
  }, []);

  // ---- viewport
  const ready = loaded && model.length > 0;
  const fitted = useRef(0);
  const fitTo = useGraphView((s) => s.fitTo);
  useEffect(() => {
    if (!ready || fitRequest === fitted.current) return;
    fitted.current = fitRequest;
    // Fit the nodes that just arrived when the store names them, otherwise the whole graph.
    const target = fitTo.length ? fitTo.filter((id) => model.some((n) => n.id === id)).map((id) => ({ id })) : null;
    const t = setTimeout(() => {
      void rf.fitView(target && target.length
        ? { nodes: target, padding: 0.5, maxZoom: 1.1, minZoom: 0.2, duration: 0 }
        : { padding: 0.06, maxZoom: 1.1, duration: 0 });
    }, 60);
    return () => clearTimeout(t);
  }, [ready, fitRequest, fitTo, rf, model]);

  useEffect(() => {
    if (!focusRequest || focusRequest.nodeIds.length === 0) return;
    const t = setTimeout(() => {
      void rf.fitView({ nodes: focusRequest.nodeIds.map((id) => ({ id })), padding: 0.6, maxZoom: 1.15, minZoom: 0.4, duration: 220 });
    }, 40);
    return () => clearTimeout(t);
  }, [focusRequest, rf]);

  const onMoveEnd = useCallback((_: unknown, viewport: Viewport) => useGraphView.getState().setViewport(viewport), []);

  // ---- context menu (pointer and keyboard)
  const openMenuFor = useCallback((nodeId: string | null, x: number, y: number) => {
    const store = useEngage.getState();
    if (nodeId && !store.selection.includes(nodeId)) store.select([nodeId]);
    store.openContextMenu({ x, y, nodeId });
  }, []);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
      const el = (document.activeElement as HTMLElement | null)?.closest<HTMLElement>(".react-flow__node");
      if (!el?.dataset.id) return;
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      openMenuFor(el.dataset.id, rect.left + 24, rect.bottom - 8);
    }
  };

  if (!graph) return null;
  if (canvasNodes(graph.nodes).length === 0) {
    return (
      <div className="eg-canvas eg-canvas--empty">
        <EmptyState icon="server" title="No targets yet" action={
          <Button variant="primary" icon="plus" onClick={() => useEngage.getState().openDialog({ type: "add-target" })}
            disabledReason={canAdd ? null : "Your role is not permitted to add targets."}>Add target</Button>
        }>
          Add an IP address or hostname. It becomes a root of the graph, and imported results expand beneath it.
        </EmptyState>
      </div>
    );
  }

  return (
    <div className="eg-canvas" ref={wrapper} onKeyDown={onKeyDown}>
      {loaded ? (
        <ReactFlow<EngageNode>
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onNodesChange={onNodesChange}
          onMoveEnd={onMoveEnd}
          onNodeContextMenu={(e, node) => { e.preventDefault(); openMenuFor(node.id, e.clientX, e.clientY); }}
          onPaneContextMenu={(e) => { e.preventDefault(); openMenuFor(null, (e as MouseEvent).clientX, (e as MouseEvent).clientY); }}
          onNodeDoubleClick={(_, node) => useEngage.getState().select([node.id], { tab: "details" })}
          onPaneClick={() => useEngage.getState().openContextMenu(null)}
          defaultViewport={savedViewport ?? undefined}
          colorMode={theme}
          minZoom={0.08}
          maxZoom={2.5}
          nodesConnectable={false}
          edgesFocusable={false}
          deleteKeyCode={null}
          multiSelectionKeyCode={["Shift", "Meta", "Control"]}
          selectionOnDrag={selectMode}
          panOnDrag={selectMode ? [1, 2] : true}
          selectNodesOnDrag={false}
          zoomOnDoubleClick={false}
          onlyRenderVisibleElements={graph.nodes.length > 250}
          aria-label="Engagement graph. Tab moves between nodes, Enter selects, Shift+F10 opens the actions for the focused node."
        >
          <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} />
          {minimap ? (
            <MiniMap pannable zoomable ariaLabel="Graph minimap" nodeStrokeWidth={2}
              nodeClassName={(n) => `eg-mini eg-mini--${(n.data as EngageNode["data"]).present.kind} ${(n.data as EngageNode["data"]).present.severity ? `eg-mini--sev-${(n.data as EngageNode["data"]).present.severity}` : ""}`} />
          ) : null}
        </ReactFlow>
      ) : null}
    </div>
  );
}
