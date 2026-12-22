// Pure graph read-model helpers: visual hierarchy, visibility, filters and search.
// Nothing here depends on the renderer, so it runs under node --test.

import {
  ENTITY_KINDS, RELATIONSHIP_SCHEMA, REMEDIATION_STATES, SEVERITIES, VALIDATION_STATES,
  type EntityKind, type GraphEdge, type GraphNode, type RemediationState, type Severity, type ValidationState,
} from "../../shared/contracts.ts";

export interface VisualEdge { id: string; parent: string; child: string; edge: GraphEdge }

export interface Hierarchy {
  /** Edges oriented parent -> child for layout. Semantic direction stays on `edge`. */
  visualEdges: VisualEdge[];
  parent: Map<string, string | null>;
  children: Map<string, string[]>;
  roots: string[];
  /** Connected component index per node, over all edges. */
  component: Map<string, number>;
  componentCount: number;
}

const KIND_ORDER = new Map(ENTITY_KINDS.map((k, i) => [k, i]));

export function computeHierarchy(nodes: GraphNode[], edges: GraphEdge[]): Hierarchy {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const visualEdges: VisualEdge[] = [];
  const down = new Map<string, string[]>();
  for (const edge of edges) {
    if (!byId.has(edge.sourceNodeId) || !byId.has(edge.targetNodeId)) continue;
    const forward = RELATIONSHIP_SCHEMA[edge.relationship]?.hierarchy !== "reverse";
    const parent = forward ? edge.sourceNodeId : edge.targetNodeId;
    const child = forward ? edge.targetNodeId : edge.sourceNodeId;
    visualEdges.push({ id: edge.id, parent, child, edge });
    if (!down.has(parent)) down.set(parent, []);
    down.get(parent)!.push(child);
  }
  const order = (a: string, b: string) => {
    const na = byId.get(a)!, nb = byId.get(b)!;
    return (KIND_ORDER.get(na.entityKind)! - KIND_ORDER.get(nb.entityKind)!)
      || na.label.localeCompare(nb.label, undefined, { numeric: true }) || a.localeCompare(b);
  };
  for (const list of down.values()) list.sort(order);

  // Spanning hierarchy: breadth-first from asset roots, then from anything unreached.
  const parent = new Map<string, string | null>();
  const children = new Map<string, string[]>();
  const roots: string[] = [];
  const visit = (root: string) => {
    parent.set(root, null);
    roots.push(root);
    const queue = [root];
    while (queue.length) {
      const id = queue.shift()!;
      for (const child of down.get(id) ?? []) {
        if (parent.has(child)) continue;
        parent.set(child, id);
        if (!children.has(id)) children.set(id, []);
        children.get(id)!.push(child);
        queue.push(child);
      }
    }
  };
  const assets = nodes.filter((n) => n.entityKind === "asset").map((n) => n.id).sort(order);
  for (const id of assets) if (!parent.has(id)) visit(id);
  const hasVisualParent = new Set(visualEdges.map((e) => e.child));
  for (const id of nodes.map((n) => n.id).sort(order)) if (!parent.has(id) && !hasVisualParent.has(id)) visit(id);
  for (const id of nodes.map((n) => n.id).sort(order)) if (!parent.has(id)) visit(id);

  // Components by union-find over every edge.
  const uf = new Map<string, string>(nodes.map((n) => [n.id, n.id]));
  const find = (x: string): string => {
    let r = x;
    while (uf.get(r) !== r) r = uf.get(r)!;
    while (uf.get(x) !== r) { const next = uf.get(x)!; uf.set(x, r); x = next; }
    return r;
  };
  for (const e of visualEdges) uf.set(find(e.parent), find(e.child));
  const component = new Map<string, number>();
  const index = new Map<string, number>();
  for (const id of roots.concat(nodes.map((n) => n.id))) {
    const r = find(id);
    if (!index.has(r)) index.set(r, index.size);
    component.set(id, index.get(r)!);
  }
  return { visualEdges, parent, children, roots, component, componentCount: index.size };
}

export function descendants(h: Hierarchy, id: string): string[] {
  const out: string[] = [];
  const stack = [...(h.children.get(id) ?? [])];
  while (stack.length) {
    const next = stack.pop()!;
    out.push(next);
    stack.push(...(h.children.get(next) ?? []));
  }
  return out;
}

// ---------------------------------------------------------------- filters

export interface Filters {
  kinds: EntityKind[];
  severities: Severity[];
  validation: ValidationState[];
  remediation: RemediationState[];
}

export const DEFAULT_FILTERS: Filters = {
  kinds: [...ENTITY_KINDS], severities: [...SEVERITIES], validation: [...VALIDATION_STATES], remediation: [...REMEDIATION_STATES],
};

export function activeFilterCount(f: Filters): number {
  return (f.kinds.length < ENTITY_KINDS.length ? 1 : 0) + (f.severities.length < SEVERITIES.length ? 1 : 0)
    + (f.validation.length < VALIDATION_STATES.length ? 1 : 0) + (f.remediation.length < REMEDIATION_STATES.length ? 1 : 0);
}

export function passesFilters(node: GraphNode, f: Filters): boolean {
  if (!f.kinds.includes(node.entityKind)) return false;
  const e = node.entity;
  if (e.kind === "finding") {
    return f.severities.includes(e.severity) && f.validation.includes(e.validation) && f.remediation.includes(e.remediationStatus);
  }
  if (e.kind === "remediation") return f.remediation.includes(e.status);
  return true;
}

export interface Visibility {
  /** Rendered on the canvas. */
  visible: Set<string>;
  hiddenByCollapse: Set<string>;
  hiddenByFilter: Set<string>;
  /** Hidden descendant count per collapsed node. */
  hiddenChildren: Map<string, number>;
}

/** Filters and collapse only affect what is drawn. Domain data is never changed by either. */
export function computeVisibility(nodes: GraphNode[], h: Hierarchy, collapsed: readonly string[], filters: Filters): Visibility {
  const hiddenByCollapse = new Set<string>();
  const hiddenChildren = new Map<string, number>();
  const known = new Set(nodes.map((n) => n.id));
  for (const id of collapsed) {
    if (!known.has(id)) continue;
    const below = descendants(h, id);
    hiddenChildren.set(id, below.length);
    for (const d of below) hiddenByCollapse.add(d);
  }
  const hiddenByFilter = new Set<string>();
  const visible = new Set<string>();
  for (const n of nodes) {
    if (hiddenByCollapse.has(n.id)) continue;
    if (!passesFilters(n, filters)) hiddenByFilter.add(n.id);
    else visible.add(n.id);
  }
  return { visible, hiddenByCollapse, hiddenByFilter, hiddenChildren };
}

// ---------------------------------------------------------------- search

/** Text a node can be found by: label, identifiers, owning asset, finding title and references. */
export function searchText(node: GraphNode, assetIdentifier: string | null): string {
  const e = node.entity;
  const parts: Array<string | null | undefined> = [node.label, node.id, node.entityId, node.entityKind, assetIdentifier];
  switch (e.kind) {
    case "asset": parts.push(e.identifier, e.displayName); break;
    case "service": parts.push(e.name, e.product, e.version, `${e.port}`, `${e.port}/${e.transport}`); break;
    case "technology": parts.push(e.name, e.version); break;
    case "endpoint": parts.push(e.path, e.method, e.statusCode === null ? null : `${e.statusCode}`); break;
    case "observation": parts.push(e.title, e.obsKind, e.tool); break;
    case "finding": parts.push(e.title, e.severity, e.validation, ...e.cve, ...e.cwe); break;
    case "evidence": parts.push(e.title, e.filename, e.contentHash, e.source); break;
    case "remediation": parts.push(e.recommendation, e.owner, e.status); break;
  }
  return parts.filter(Boolean).join(" \u0001 ").toLowerCase();
}

export function searchNodes(nodes: GraphNode[], query: string): GraphNode[] {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return [];
  const assets = new Map<string, string>();
  for (const n of nodes) if (n.entity.kind === "asset") assets.set(n.entity.id, n.entity.identifier);
  return nodes.filter((n) => {
    const assetId = "assetId" in n.entity ? n.entity.assetId : null;
    const text = searchText(n, assetId ? assets.get(assetId) ?? null : null);
    return terms.every((t) => text.includes(t));
  });
}
