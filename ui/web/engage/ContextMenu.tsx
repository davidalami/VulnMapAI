// Context menu for nodes, multi-selections and the empty canvas. Node actions come from
// the same registry as the inspector's Actions tab.

import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Icon, type IconName } from "../icons.tsx";
import { useApp } from "../app-store.ts";
import { cx } from "../ui.tsx";
import { actionsFor, contextFor, GROUP_ORDER } from "./action-registry.ts";
import { nodeById, useEngage } from "./engage-store.ts";
import { KIND_LABEL } from "./entity-presenters.ts";
import { useGraphView } from "./graph-view-store.ts";

interface Item { key: string; label: string; icon: IconName; description?: string; reason: string | null; run: () => void }
interface Section { title: string; items: Item[]; note?: string }

export function ContextMenu() {
  const menu = useEngage((s) => s.contextMenu);
  const graph = useEngage((s) => s.graph);
  const selection = useEngage((s) => s.selection);
  const permissions = useApp((s) => s.permissions);
  const pinned = useGraphView((s) => s.pinned);
  const collapsed = useGraphView((s) => s.collapsed);
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);

  const close = (restoreFocus = false) => {
    const nodeId = useEngage.getState().contextMenu?.nodeId;
    useEngage.getState().openContextMenu(null);
    if (restoreFocus && nodeId) (document.querySelector(`.react-flow__node[data-id="${nodeId}"]`) as HTMLElement | null)?.focus();
  };

  const sections = useMemo<Section[]>(() => {
    if (!menu) return [];
    const engage = useEngage.getState();
    const view = useGraphView.getState();
    const node = nodeById(graph, menu.nodeId);
    if (!node) {
      const can = (p: string) => permissions.includes(p as never);
      return [{
        title: "Canvas",
        items: [
          { key: "add", label: "Add target", icon: "plus", reason: can("asset.add") ? null : "Your role is not permitted to add targets.", run: () => engage.openDialog({ type: "add-target" }) },
          { key: "import", label: "Import results", icon: "upload", reason: can("import.run") ? null : "Your role is not permitted to import results.", run: () => engage.openDialog({ type: "import" }) },
          { key: "fit", label: "Fit graph", icon: "fit", reason: null, run: () => useGraphView.setState((s) => ({ fitRequest: s.fitRequest + 1 })) },
          { key: "layout", label: "Re-layout graph", icon: "layout", reason: null, run: () => { void view.relayout(); } },
        ],
      }];
    }
    if (selection.length > 1 && selection.includes(node.id)) {
      const ids = selection;
      const withChildren = ids.filter((id) => (view.hierarchy?.children.get(id)?.length ?? 0) > 0);
      return [{
        title: `${ids.length} entities selected`,
        note: "Bulk actions change the view only. Nothing is run against the selected entities.",
        items: [
          { key: "fit", label: "Fit selection", icon: "fit", reason: null, run: () => engage.focusNodes(ids) },
          { key: "pin", label: "Pin positions", icon: "pin", reason: ids.every((id) => pinned.includes(id)) ? "All selected nodes are already pinned." : null, run: () => view.setPinned(ids, true) },
          { key: "unpin", label: "Unpin positions", icon: "pin", reason: ids.some((id) => pinned.includes(id)) ? null : "None of the selected nodes is pinned.", run: () => view.setPinned(ids, false) },
          { key: "collapse", label: "Collapse branches", icon: "chevron-up", reason: withChildren.some((id) => !collapsed.includes(id)) ? null : "Nothing to collapse below the selected nodes.",
            run: () => view.setCollapsed([...new Set([...collapsed, ...withChildren])], "Collapse branches") },
          { key: "expand", label: "Expand branches", icon: "chevron-down", reason: ids.some((id) => collapsed.includes(id)) ? null : "None of the selected nodes is collapsed.",
            run: () => view.setCollapsed(collapsed.filter((id) => !ids.includes(id)), "Expand branches") },
        ],
      }];
    }
    const ctx = contextFor(node);
    const resolved = actionsFor(ctx);
    return GROUP_ORDER.map((group) => ({
      title: group === "Review" ? `${KIND_LABEL[node.entityKind]}: ${node.label}` : group,
      items: resolved.filter((a) => a.def.group === group).map((a) => ({
        key: a.def.id, label: a.label, icon: a.def.icon, description: a.def.description, reason: a.reason, run: () => a.def.run(ctx),
      })),
    })).filter((s) => s.items.length > 0);
    // pinned/collapsed are read through contextFor; listed so labels refresh.
  }, [menu, graph, selection, permissions, pinned, collapsed]);

  useLayoutEffect(() => {
    if (!menu || !ref.current) { setPos(null); return; }
    const rect = ref.current.getBoundingClientRect();
    setPos({
      left: Math.max(8, Math.min(menu.x, window.innerWidth - rect.width - 8)),
      top: Math.max(8, Math.min(menu.y, window.innerHeight - rect.height - 8)),
    });
  }, [menu, sections]);

  // Move focus into the menu once it is positioned and visible.
  const placed = pos !== null;
  useEffect(() => {
    if (placed) (ref.current?.querySelector('[role="menuitem"]:not([aria-disabled="true"])') as HTMLElement | null)?.focus();
  }, [placed, menu]);

  useEffect(() => {
    if (!menu) return;
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) close(); };
    const onScroll = () => close();
    document.addEventListener("mousedown", onDown, true);
    window.addEventListener("resize", onScroll);
    return () => { document.removeEventListener("mousedown", onDown, true); window.removeEventListener("resize", onScroll); };
  }, [menu]);

  if (!menu) return null;

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const items = [...(ref.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
    const i = items.indexOf(document.activeElement as HTMLElement);
    if (e.key === "Escape") { e.preventDefault(); close(true); }
    else if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length]?.focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length]?.focus(); }
    else if (e.key === "Home") { e.preventDefault(); items[0]?.focus(); }
    else if (e.key === "End") { e.preventDefault(); items[items.length - 1]?.focus(); }
    else if (e.key === "Tab") { e.preventDefault(); close(true); }
  };

  const body: ReactNode = sections.map((section, si) => (
    <div key={section.title} role="group" aria-label={section.title} className="eg-menu__group">
      <div className={cx("eg-menu__title", si === 0 && "eg-menu__title--head")}>{section.title}</div>
      {section.note ? <div className="eg-menu__note">{section.note}</div> : null}
      {section.items.map((item) => (
        <button
          key={item.key} type="button" role="menuitem" className="eg-menu__item"
          aria-disabled={item.reason ? true : undefined}
          title={item.reason ?? item.description}
          onClick={() => { if (item.reason) return; close(); item.run(); }}
        >
          <Icon name={item.icon} size={15} />
          <span className="kit-grow">
            <span className="eg-menu__label">{item.label}</span>
            {item.reason ? <span className="eg-menu__reason">{item.reason}</span> : null}
          </span>
        </button>
      ))}
    </div>
  ));

  return (
    <div
      ref={ref} className="eg-menu kit-panel" role="menu" aria-label="Actions" onKeyDown={onKeyDown}
      style={{ left: pos?.left ?? menu.x, top: pos?.top ?? menu.y, visibility: pos ? "visible" : "hidden" }}
      onContextMenu={(e) => e.preventDefault()}
    >
      {body}
    </div>
  );
}
