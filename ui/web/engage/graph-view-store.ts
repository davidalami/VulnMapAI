// Per-user graph view state: positions, pins, collapsed branches, viewport and layout
// direction, with undo/redo. This is deliberately separate from assessment facts —
// nothing here can change a finding, an observation or evidence.

import { create } from "zustand";
import type { GraphReadModel, GraphViewState } from "../../shared/contracts.ts";
import { LAYOUT_VERSION } from "../../shared/contracts.ts";
import { api } from "../api.ts";
import { computeHierarchy, canvasNodes, descendants, type Hierarchy } from "./graph-model.ts";
import { computeLayout, type Direction, type Positions } from "./graph-layout.ts";

interface Snapshot { positions: Positions; pinned: string[]; collapsed: string[]; direction: Direction; label: string }

export type SaveState = "saved" | "dirty" | "saving" | "error";

interface ViewStore {
  engagementId: string | null;
  loaded: boolean;
  positions: Positions;
  pinned: string[];
  collapsed: string[];
  viewport: { x: number; y: number; zoom: number } | null;
  direction: Direction;
  revision: number;
  saveState: SaveState;
  layoutBusy: boolean;
  /** Incremented when the canvas should fit the whole graph (first layout, explicit re-layout). */
  fitRequest: number;
  /** Nodes the next fit should frame; empty means the whole graph. */
  fitTo: string[];
  past: Snapshot[];
  future: Snapshot[];
  graph: GraphReadModel | null;
  hierarchy: Hierarchy | null;

  load: (engagementId: string) => Promise<void>;
  reset: () => void;
  reconcile: (graph: GraphReadModel) => Promise<void>;
  moveNodes: (moves: Positions) => void;
  setPinned: (ids: string[], pinned: boolean) => void;
  toggleCollapse: (id: string) => void;
  setCollapsed: (ids: string[], label: string) => void;
  relayout: () => Promise<void>;
  setDirection: (direction: Direction) => Promise<void>;
  setViewport: (viewport: { x: number; y: number; zoom: number }) => void;
  undo: () => void;
  redo: () => void;
  retrySave: () => void;
}

const MAX_HISTORY = 60;
let saveTimer: ReturnType<typeof setTimeout> | null = null;
let layoutSeq = 0;
let animation = 0;
let lastMove = { key: "", at: 0 };

const reducedMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

export const useGraphView = create<ViewStore>((set, get) => {
  const snapshot = (label: string): Snapshot => {
    const s = get();
    return { positions: s.positions, pinned: s.pinned, collapsed: s.collapsed, direction: s.direction, label };
  };

  const scheduleSave = () => {
    set({ saveState: "dirty" });
    if (saveTimer) clearTimeout(saveTimer);
    saveTimer = setTimeout(save, 700);
  };

  const save = async () => {
    const s = get();
    if (!s.engagementId || !s.loaded) return;
    const engagementId = s.engagementId;
    set({ saveState: "saving" });
    try {
      const { view } = await api.saveView(engagementId, {
        positions: s.positions, pinnedNodeIds: s.pinned, collapsedNodeIds: s.collapsed, viewport: s.viewport, direction: s.direction, revision: s.revision,
      });
      if (get().engagementId !== engagementId) return;
      // Anything changed while the request was in flight stays dirty and is saved next.
      set((cur) => ({ revision: view.revision, saveState: cur.saveState === "saving" ? "saved" : cur.saveState }));
    } catch {
      if (get().engagementId === engagementId) set({ saveState: "error" });
    }
  };

  /** Record an undoable edit. */
  const edit = (label: string, patch: Partial<Pick<ViewStore, "positions" | "pinned" | "collapsed" | "direction">>) => {
    set((s) => ({ past: [...s.past.slice(-MAX_HISTORY + 1), snapshot(label)], future: [], ...patch }));
    scheduleSave();
  };

  const layoutIds = (h: Hierarchy, graph: GraphReadModel, collapsed: string[]): Set<string> => {
    const hidden = new Set<string>();
    for (const id of collapsed) for (const d of descendants(h, id)) hidden.add(d);
    // Only the structural spine is laid out; scan records and findings live in the inspector.
    return new Set(canvasNodes(graph.nodes).map((n) => n.id).filter((id) => !hidden.has(id)));
  };

  const animateTo = (target: Positions) => {
    cancelAnimationFrame(animation);
    const from = get().positions;
    const ids = Object.keys(target);
    const moving = ids.filter((id) => from[id] && (from[id].x !== target[id].x || from[id].y !== target[id].y));
    if (reducedMotion() || moving.length === 0 || ids.length > 400) {
      set((s) => ({ positions: { ...s.positions, ...target } }));
      return;
    }
    const start = performance.now();
    const duration = 220;
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const k = 1 - (1 - t) ** 3;
      const frame: Positions = {};
      for (const id of ids) {
        const a = from[id];
        frame[id] = a ? { x: a.x + (target[id].x - a.x) * k, y: a.y + (target[id].y - a.y) * k } : target[id];
      }
      set((s) => ({ positions: { ...s.positions, ...(t === 1 ? target : frame) } }));
      if (t < 1) animation = requestAnimationFrame(step);
    };
    animation = requestAnimationFrame(step);
  };

  const runLayout = async (affected: Set<number> | "all", opts: { animate: boolean; fit: boolean }) => {
    const s = get();
    if (!s.graph || !s.hierarchy) return;
    const seq = ++layoutSeq;
    set({ layoutBusy: true });
    try {
      const target = await computeLayout({
        hierarchy: s.hierarchy, layoutIds: layoutIds(s.hierarchy, s.graph, s.collapsed), positions: s.positions,
        pinned: new Set(s.pinned), direction: s.direction, affected,
      });
      if (seq !== layoutSeq) return; // a newer layout superseded this one
      if (opts.animate) animateTo(target);
      else set((cur) => ({ positions: { ...cur.positions, ...target } }));
      if (opts.fit) set((cur) => ({ fitTo: [], fitRequest: cur.fitRequest + 1 }));
      scheduleSave();
    } finally {
      if (seq === layoutSeq) set({ layoutBusy: false });
    }
  };

  return {
    engagementId: null, loaded: false, positions: {}, pinned: [], collapsed: [], viewport: null, direction: "RIGHT",
    revision: 0, saveState: "saved", layoutBusy: false, fitRequest: 0, fitTo: [], past: [], future: [], graph: null, hierarchy: null,

    reset: () => {
      if (saveTimer) clearTimeout(saveTimer);
      cancelAnimationFrame(animation);
      layoutSeq++;
      set({ engagementId: null, loaded: false, positions: {}, pinned: [], collapsed: [], viewport: null, direction: "RIGHT", revision: 0,
        saveState: "saved", layoutBusy: false, fitTo: [], past: [], future: [], graph: null, hierarchy: null });
    },

    load: async (engagementId) => {
      // The caller resets the store when the engagement changes; the graph may already be here.
      set({ engagementId, loaded: false });
      let view: GraphViewState | null = null;
      try { view = await api.view(engagementId); } catch { /* start from an automatic layout */ }
      if (get().engagementId !== engagementId) return;
      // Positions saved under an older layout are dropped: they would hold the previous, sparser
      // arrangement in place and make a density change look as if it never took effect.
      const stale = view !== null && (view.layoutVersion ?? 0) < LAYOUT_VERSION;
      set({
        loaded: true,
        positions: stale ? {} : view?.positions ?? {}, pinned: stale ? [] : view?.pinnedNodeIds ?? [],
        collapsed: view?.collapsedNodeIds ?? [],
        viewport: stale ? null : view?.viewport ?? null,
        direction: view?.direction ?? "RIGHT", revision: view?.revision ?? 0,
      });
      const graph = get().graph;
      if (graph) await get().reconcile(graph);
    },

    /** Called with every committed graph revision. Only new nodes get positions. */
    reconcile: async (graph) => {
      const hierarchy = computeHierarchy(graph.nodes, graph.edges);
      set({ graph, hierarchy });
      const s = get();
      if (!s.loaded) return;
      const ids = layoutIds(hierarchy, graph, s.collapsed);
      const missing = [...ids].filter((id) => !s.positions[id]);
      if (missing.length === 0) return;
      const first = Object.keys(s.positions).length === 0;
      if (first) {
        await runLayout("all", { animate: false, fit: !s.viewport });
        // A saved viewport may not show this layout at all, so confirm the graph is in view.
        if (s.viewport) set((cur) => ({ fitTo: [...ids], fitRequest: cur.fitRequest }));
        return;
      }
      await runLayout(new Set(missing.map((id) => hierarchy.component.get(id)!)), { animate: true, fit: false });
      // Bring what just arrived into view. Without this a newly added target can be laid out
      // outside the current viewport, which reads as "the canvas cleared itself".
      set((cur) => ({ fitTo: missing, fitRequest: cur.fitRequest }));
    },

    moveNodes: (moves) => {
      const ids = Object.keys(moves).sort();
      if (ids.length === 0) return;
      const key = ids.join(",");
      const now = Date.now();
      const s = get();
      const patch = { positions: { ...s.positions, ...moves }, pinned: [...new Set([...s.pinned, ...ids])] };
      // Keyboard nudges of the same nodes in quick succession collapse into one undo step.
      if (key === lastMove.key && now - lastMove.at < 700 && s.past.length > 0) { set(patch); scheduleSave(); }
      else edit(ids.length === 1 ? "Move node" : `Move ${ids.length} nodes`, patch);
      lastMove = { key, at: now };
    },

    setPinned: (ids, pinned) => {
      const s = get();
      const next = pinned ? [...new Set([...s.pinned, ...ids])] : s.pinned.filter((id) => !ids.includes(id));
      if (next.length === s.pinned.length && next.every((id) => s.pinned.includes(id))) return;
      edit(pinned ? "Pin position" : "Unpin position", { pinned: next });
    },

    toggleCollapse: (id) => {
      const s = get();
      const isCollapsed = s.collapsed.includes(id);
      get().setCollapsed(isCollapsed ? s.collapsed.filter((c) => c !== id) : [...s.collapsed, id], isCollapsed ? "Expand branch" : "Collapse branch");
    },

    setCollapsed: (ids, label) => {
      const s = get();
      const expanding = s.collapsed.filter((id) => !ids.includes(id));
      edit(label, { collapsed: ids });
      if (expanding.length && s.hierarchy) {
        // Newly revealed nodes may have no position yet; arrange just those branches.
        void runLayout(new Set(expanding.map((id) => s.hierarchy!.component.get(id)!).filter((c) => c !== undefined)), { animate: true, fit: false });
      }
    },

    relayout: async () => {
      set((s) => ({ past: [...s.past.slice(-MAX_HISTORY + 1), snapshot("Re-layout graph")], future: [] }));
      await runLayout("all", { animate: true, fit: true });
    },

    setDirection: async (direction) => {
      if (get().direction === direction) return;
      edit("Change layout direction", { direction });
      await runLayout("all", { animate: false, fit: true });
    },

    setViewport: (viewport) => {
      const cur = get().viewport;
      if (cur && Math.abs(cur.x - viewport.x) < 0.5 && Math.abs(cur.y - viewport.y) < 0.5 && Math.abs(cur.zoom - viewport.zoom) < 0.001) return;
      set({ viewport });
      if (get().loaded) scheduleSave();
    },

    undo: () => {
      const s = get();
      const prev = s.past[s.past.length - 1];
      if (!prev) return;
      cancelAnimationFrame(animation);
      layoutSeq++;
      set({
        past: s.past.slice(0, -1), future: [...s.future, snapshot(prev.label)],
        // Nodes added after the snapshot keep their current position.
        positions: { ...s.positions, ...prev.positions }, pinned: prev.pinned, collapsed: prev.collapsed, direction: prev.direction, layoutBusy: false,
      });
      scheduleSave();
    },

    redo: () => {
      const s = get();
      const next = s.future[s.future.length - 1];
      if (!next) return;
      cancelAnimationFrame(animation);
      layoutSeq++;
      set({
        future: s.future.slice(0, -1), past: [...s.past, snapshot(next.label)],
        positions: { ...s.positions, ...next.positions }, pinned: next.pinned, collapsed: next.collapsed, direction: next.direction, layoutBusy: false,
      });
      scheduleSave();
    },

    retrySave: () => { void save(); },
  };
});

/** Flush a pending save, e.g. before the page is hidden. */
export function flushViewSave(): void {
  const s = useGraphView.getState();
  if (s.saveState !== "dirty" || !s.engagementId) return;
  if (saveTimer) clearTimeout(saveTimer);
  const body = JSON.stringify({ positions: s.positions, pinnedNodeIds: s.pinned, collapsedNodeIds: s.collapsed, viewport: s.viewport, direction: s.direction, revision: s.revision });
  void fetch(`/api/engagements/${encodeURIComponent(s.engagementId)}/view`, { method: "PUT", headers: { "Content-Type": "application/json" }, body, keepalive: true, credentials: "same-origin" });
}
