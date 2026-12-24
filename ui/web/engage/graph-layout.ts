// Layered, root-oriented layout behind a small adapter. ELK is loaded on demand so it
// stays out of the startup bundle; nothing else in the app knows about ELK's node shape.

import type { Hierarchy } from "./graph-model.ts";

// Node geometry is shared with the renderer: the layout reserves exactly the box the CSS draws,
// so a change here has to be mirrored in `.eg-node` in engage.css.
export const NODE_W = 208;
export const NODE_H = 58;
/** Clear space between sibling branches and between layers. Dense by design. */
const GAP = 20;
/** Space between the end of one layer and the start of the next. */
const LAYER_GAP = 46;

export type Direction = "DOWN" | "RIGHT";
export type Positions = Record<string, { x: number; y: number }>;

interface Box { x: number; y: number; w: number; h: number }

let elkPromise: Promise<{ layout: (graph: unknown) => Promise<{ children?: Array<{ id: string; x?: number; y?: number }> }> }> | null = null;

async function elk() {
  if (!elkPromise) {
    elkPromise = import("elkjs/lib/elk.bundled.js").then((mod) => {
      const ELK = (mod as unknown as { default: new () => { layout: (g: unknown) => Promise<{ children?: Array<{ id: string; x?: number; y?: number }> }> } }).default;
      return new ELK();
    });
  }
  return elkPromise;
}

/** Ideal positions for one connected component, origin at its top-left. */
async function layoutComponent(ids: string[], edges: Array<{ parent: string; child: string }>, direction: Direction): Promise<Positions> {
  if (ids.length === 1) return { [ids[0]]: { x: 0, y: 0 } };
  const engine = await elk();
  const result = await engine.layout({
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": direction,
      "elk.spacing.nodeNode": String(GAP),
      "elk.layered.spacing.nodeNodeBetweenLayers": String(LAYER_GAP),
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
      "elk.layered.nodePlacement.strategy": "BRANDES_KOEPF",
      "elk.layered.nodePlacement.bk.fixedAlignment": "BALANCED",
      "elk.edgeRouting": "POLYLINE",
      // Edge labels are revealed on hover rather than laid out between layers, so ELK does not
      // need to reserve label space; without this the first layer is padded far wider.
      "elk.edgeLabels.placement": "CENTER",
      "elk.spacing.edgeLabel": "0",
    },
    children: ids.map((id) => ({ id, width: NODE_W, height: NODE_H })),
    edges: edges.map((e, i) => ({ id: `e${i}`, sources: [e.parent], targets: [e.child] })),
  });
  const out: Positions = {};
  for (const child of result.children ?? []) out[child.id] = { x: Math.round(child.x ?? 0), y: Math.round(child.y ?? 0) };
  return normalizeLayers(out, direction);
}

/**
 * Rewrites each layer's depth coordinate to an exact multiple of the node size plus the gap.
 *
 * ELK treats `spacing.nodeNodeBetweenLayers` as a minimum and adds its own padding, which left
 * the first layer ~28px wider than the second. Normalizing the depth axis keeps every layer the
 * same distance apart, so the tree stays as dense as the constants say it is.
 */
function normalizeLayers(positions: Positions, direction: Direction): Positions {
  const depth = (p: { x: number; y: number }) => (direction === "DOWN" ? p.y : p.x);
  const levels = [...new Set(Object.values(positions).map(depth))].sort((a, b) => a - b);
  const step = direction === "DOWN" ? NODE_H + GAP : NODE_W + LAYER_GAP;
  const remap = new Map(levels.map((value, index) => [value, index * step]));
  const out: Positions = {};
  for (const [id, p] of Object.entries(positions)) {
    const d = remap.get(depth(p))!;
    out[id] = direction === "DOWN" ? { x: p.x, y: d } : { x: d, y: p.y };
  }
  return out;
}

function bounds(ids: string[], positions: Positions): Box | null {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const id of ids) {
    const p = positions[id];
    if (!p) continue;
    minX = Math.min(minX, p.x); minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x + NODE_W); maxY = Math.max(maxY, p.y + NODE_H);
  }
  return minX === Infinity ? null : { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
}

const overlaps = (a: Box, b: Box) =>
  a.x < b.x + b.w + GAP && b.x < a.x + a.w + GAP && a.y < b.y + b.h + GAP && b.y < a.y + a.h + GAP;

export interface LayoutRequest {
  hierarchy: Hierarchy;
  /** Nodes taking part in layout (not hidden by a collapsed ancestor). */
  layoutIds: Set<string>;
  positions: Positions;
  pinned: Set<string>;
  direction: Direction;
  /** Component indexes to re-arrange, or "all". Other components keep their internal arrangement. */
  affected: Set<number> | "all";
}

/**
 * Compute target positions.
 *  - Affected components are laid out afresh and anchored at their root's current position,
 *    so a branch that grows stays where the operator put it.
 *  - Pinned nodes never move.
 *  - Unaffected components are only ever translated as a rigid block, and only to clear
 *    an overlap; their internal arrangement is preserved.
 */
export async function computeLayout(req: LayoutRequest): Promise<Positions> {
  const { hierarchy, layoutIds, positions, pinned, direction } = req;
  const groups = new Map<number, string[]>();
  for (const id of layoutIds) {
    const c = hierarchy.component.get(id);
    if (c === undefined) continue;
    if (!groups.has(c)) groups.set(c, []);
    groups.get(c)!.push(id);
  }
  // Keep model order stable: roots first, then breadth-first through the spanning hierarchy.
  const orderIndex = new Map<string, number>();
  const queue = [...hierarchy.roots];
  while (queue.length) {
    const id = queue.shift()!;
    orderIndex.set(id, orderIndex.size);
    queue.push(...(hierarchy.children.get(id) ?? []));
  }
  for (const ids of groups.values()) ids.sort((a, b) => (orderIndex.get(a) ?? 0) - (orderIndex.get(b) ?? 0));

  const target: Positions = {};
  const fixed: Array<{ comp: number; box: Box }> = [];
  const movable: Array<{ comp: number; ids: string[]; box: Box }> = [];
  const fresh: Array<{ comp: number; ids: string[]; ideal: Positions }> = [];

  for (const [comp, ids] of groups) {
    const isAffected = req.affected === "all" || req.affected.has(comp);
    if (!isAffected) {
      for (const id of ids) if (positions[id]) target[id] = positions[id];
      const box = bounds(ids, positions);
      if (!box) continue;
      if (ids.some((id) => pinned.has(id))) fixed.push({ comp, box });
      else movable.push({ comp, ids, box });
      continue;
    }
    const idSet = new Set(ids);
    const edges = hierarchy.visualEdges.filter((e) => idSet.has(e.parent) && idSet.has(e.child));
    const ideal = await layoutComponent(ids, edges, direction);
    const anchor = req.affected === "all" ? undefined : ids.find((id) => positions[id] && hierarchy.parent.get(id) === null) ?? ids.find((id) => positions[id]);
    if (anchor && ideal[anchor]) {
      const dx = positions[anchor].x - ideal[anchor].x;
      const dy = positions[anchor].y - ideal[anchor].y;
      for (const id of ids) target[id] = pinned.has(id) && positions[id] ? positions[id] : { x: ideal[id].x + dx, y: ideal[id].y + dy };
      const box = bounds(ids, target);
      if (box) fixed.push({ comp, box });
    } else {
      fresh.push({ comp, ids, ideal });
    }
  }

  // Unanchored components (first layout, or a brand-new root) are placed after everything
  // else: side by side when the layout flows down, stacked when it flows right.
  const down = direction === "DOWN";
  const existing = [...fixed.map((f) => f.box), ...movable.map((m) => m.box)];
  let cursor = existing.reduce((max, b) => Math.max(max, down ? b.x + b.w + GAP : b.y + b.h + GAP), 0);
  const cross = existing.length ? Math.min(...existing.map((b) => (down ? b.y : b.x))) : 0;
  fresh.sort((a, b) => (orderIndex.get(a.ids[0]) ?? 0) - (orderIndex.get(b.ids[0]) ?? 0));
  // Targets without results yet would stretch the graph sideways if each took its own
  // column, so lone nodes are stacked in a single column after the multi-node components.
  const multi = fresh.filter((f) => f.ids.length > 1);
  const lone = fresh.filter((f) => f.ids.length === 1);
  for (const f of multi) {
    const box = bounds(f.ids, f.ideal)!;
    const ox = down ? cursor : cross;
    const oy = down ? cross : cursor;
    for (const id of f.ids) {
      target[id] = pinned.has(id) && positions[id] ? positions[id] : { x: f.ideal[id].x - box.x + ox, y: f.ideal[id].y - box.y + oy };
    }
    fixed.push({ comp: f.comp, box: { x: ox, y: oy, w: box.w, h: box.h } });
    cursor += (down ? box.w : box.h) + GAP * 1.5;
  }
  lone.forEach((f, i) => {
    const id = f.ids[0];
    const step = i * ((down ? NODE_H : NODE_W) + 20);
    const pos = down ? { x: cursor, y: cross + step } : { x: cross + step, y: cursor };
    target[id] = pinned.has(id) && positions[id] ? positions[id] : pos;
    fixed.push({ comp: f.comp, box: { x: pos.x, y: pos.y, w: NODE_W, h: NODE_H } });
  });

  // Push unaffected, unpinned components (as rigid blocks) out of any overlap, along the
  // axis components are arranged on.
  const obstacles = fixed.map((f) => f.box);
  const start = (b: Box) => (down ? b.x : b.y);
  const size = (b: Box) => (down ? b.w : b.h);
  movable.sort((a, b) => start(a.box) - start(b.box));
  const shifted = (b: Box, delta: number): Box => (down ? { ...b, x: b.x + delta } : { ...b, y: b.y + delta });
  // Sweep in one direction until the block is clear of every obstacle.
  const sweep = (box: Box, dir: 1 | -1): number => {
    let delta = 0;
    for (let guard = 0; guard < 200; guard++) {
      const moved = shifted(box, delta);
      const hit = obstacles.find((o) => overlaps(moved, o));
      if (!hit) return delta;
      delta = dir > 0 ? start(hit) + size(hit) + GAP - start(box) : start(hit) - GAP - size(box) - start(box);
    }
    return delta;
  };
  for (const m of movable) {
    let delta = 0;
    if (obstacles.some((o) => overlaps(m.box, o))) {
      const forward = sweep(m.box, 1);
      const backward = sweep(m.box, -1);
      delta = Math.abs(backward) < Math.abs(forward) ? backward : forward;
    }
    if (delta !== 0) {
      for (const id of m.ids) target[id] = down ? { x: positions[id].x + delta, y: positions[id].y } : { x: positions[id].x, y: positions[id].y + delta };
    }
    obstacles.push(shifted(m.box, delta));
  }
  return target;
}
