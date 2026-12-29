// Engage workspace: tool rail, graph canvas (or table), inspector and activity bar.

import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from "react";
import { ReactFlowProvider } from "@xyflow/react";
import { readEngagePrefs, useApp, writeEngagePrefs } from "../app-store.ts";
import { formatDateTime } from "../format.ts";
import { Icon } from "../icons.tsx";
import { Button, Chip, cx, EmptyState, ErrorBanner, Loading } from "../ui.tsx";
import { ActionDialog } from "./ActionDialogs.tsx";
import { ActivityBar } from "./ActivityPanel.tsx";
import { ContextMenu } from "./ContextMenu.tsx";
import { ActivityDialog, AddTargetDialog, ExportDialog, ImportDialog } from "./Dialogs.tsx";
import { nodeById, useEngage } from "./engage-store.ts";
import { EntityTable } from "./EntityTable.tsx";
import { GraphCanvas } from "./GraphCanvas.tsx";
import { GraphToolbar } from "./GraphToolbar.tsx";
import { flushViewSave, useGraphView } from "./graph-view-store.ts";
import { NodeInspector } from "./NodeInspector.tsx";
import { ReportDialog } from "./ReportDialog.tsx";

const MIN_W = 320;
const MAX_W = 600;

function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(() => matchMedia("(max-width: 1023px)").matches);
  useEffect(() => {
    const mq = matchMedia("(max-width: 1023px)");
    const on = () => setNarrow(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return narrow;
}

function DialogHost() {
  const dialog = useEngage((s) => s.dialog);
  if (!dialog) return null;
  switch (dialog.type) {
    case "add-target": return <AddTargetDialog />;
    case "import": return <ImportDialog key={dialog.jobId ?? "new"} nodeId={dialog.nodeId} jobId={dialog.jobId} />;
    case "export": return <ExportDialog />;
    case "activity": return <ActivityDialog />;
    case "report": return <ReportDialog templateId={dialog.templateId} findingId={dialog.findingId} reportId={dialog.reportId} />;
    case "new-engagement": return null; // owned by the shell
    default: return <ActionDialog key={`${dialog.type}-${dialog.nodeId}`} type={dialog.type} nodeId={dialog.nodeId} />;
  }
}

/** Readers and managers see published reports only. */
function ReportsOnly() {
  const engagement = useEngage((s) => s.engagement);
  const reports = useEngage((s) => s.reports).filter((r) => r.status === "published");
  const role = useApp((s) => s.user?.role);
  return (
    <div className="eg-restricted">
      <div className="kit-card kit-stack" style={{ maxWidth: 720, width: "100%" }}>
        <div className="kit-row"><Icon name="lock" size={18} /><h2>{engagement?.name}</h2></div>
        <p className="kit-secondary">Your role ({role}) can open published reports. The assessment graph, evidence and drafts are not available to it.</p>
        {reports.length === 0 ? <p className="kit-muted">No report has been published for this engagement yet.</p> : (
          <ul className="eg-activity">
            {reports.map((r) => (
              <li key={r.id}>
                <div className="kit-row"><strong className="kit-grow kit-break">{r.title}</strong><Chip tone="resolved" icon="check">Published v{r.version}</Chip></div>
                <div className="kit-small kit-muted">Approved by {r.publishedByName} · {formatDateTime(r.publishedAt)}</div>
                <div><a className="kit-btn kit-btn--sm" href={`#/report/${r.engagementId}/${r.id}`}>Open report</a></div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

export function EngageWorkspace({ engagementId }: { engagementId: string }) {
  const status = useEngage((s) => s.status);
  const error = useEngage((s) => s.error);
  const openId = useEngage((s) => s.engagementId);
  const viewMode = useEngage((s) => s.viewMode);
  const inspectorOpen = useEngage((s) => s.inspectorOpen);
  const selection = useEngage((s) => s.selection);
  const graph = useEngage((s) => s.graph);
  const userId = useApp((s) => s.user?.id);
  const narrow = useNarrow();
  const [width, setWidth] = useState(() => Math.min(MAX_W, Math.max(MIN_W, readEngagePrefs().inspectorWidth ?? 400)));
  const root = useRef<HTMLDivElement>(null);

  // Open on first mount, when the route changes, and when the (mock) identity changes.
  useEffect(() => { void useEngage.getState().open(engagementId); }, [engagementId, userId]);
  useEffect(() => () => { flushViewSave(); useEngage.getState().close(); }, []);
  useEffect(() => {
    const prefs = readEngagePrefs();
    useEngage.setState({ inspectorOpen: narrow ? false : prefs.inspectorOpen ?? true, minimap: prefs.minimap ?? false });
  }, [narrow]);
  useEffect(() => {
    const onHide = () => { if (document.visibilityState === "hidden") flushViewSave(); };
    document.addEventListener("visibilitychange", onHide);
    window.addEventListener("pagehide", flushViewSave);
    return () => { document.removeEventListener("visibilitychange", onHide); window.removeEventListener("pagehide", flushViewSave); };
  }, []);

  // Workspace shortcuts. Ignored while typing or while a dialog is open.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      const typing = !!el && (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || el.isContentEditable);
      const s = useEngage.getState();
      if (s.dialog || document.querySelector("dialog[open]")) return;
      if (e.key === "Escape") {
        if (s.contextMenu) return; // the menu handles its own Escape
        if (s.panel) { s.setPanel(null); e.preventDefault(); }
        return;
      }
      if (typing) return;
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "z") { e.preventDefault(); if (e.shiftKey) useGraphView.getState().redo(); else useGraphView.getState().undo(); }
      else if (mod && e.key.toLowerCase() === "y") { e.preventDefault(); useGraphView.getState().redo(); }
      else if (e.key === "/" && !mod) { e.preventDefault(); if (s.panel !== "search") s.setPanel("search"); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const startResize = (e: ReactPointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const right = root.current?.getBoundingClientRect().right ?? window.innerWidth;
    const move = (ev: PointerEvent) => setWidth(Math.min(MAX_W, Math.max(MIN_W, right - ev.clientX)));
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      document.body.classList.remove("is-resizing");
      setWidth((w) => { writeEngagePrefs({ inspectorWidth: w }); return w; });
    };
    document.body.classList.add("is-resizing");
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };
  const resizeKey = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const delta = e.key === "ArrowLeft" ? 16 : e.key === "ArrowRight" ? -16 : 0;
    if (!delta) return;
    e.preventDefault();
    setWidth((w) => { const next = Math.min(MAX_W, Math.max(MIN_W, w + delta)); writeEngagePrefs({ inspectorWidth: next }); return next; });
  };

  if (openId !== engagementId || status === "loading" || status === "idle") return <div className="eg-state"><Loading label="Opening engagement…" /></div>;
  if (status === "error") {
    return (
      <div className="eg-state">
        <div style={{ maxWidth: 560, width: "100%" }} className="kit-stack">
          <ErrorBanner error={error} onRetry={() => { void useEngage.getState().open(engagementId); }} />
          <a className="kit-btn" href="#/engage" style={{ alignSelf: "flex-start" }}>Choose another engagement</a>
        </div>
      </div>
    );
  }
  if (status === "reports-only") return <ReportsOnly />;

  const single = selection.length === 1 ? nodeById(graph, selection[0]) : null;
  return (
    <ReactFlowProvider>
      <div ref={root} className={cx("eg", narrow && "eg--narrow", inspectorOpen && "eg--insp-open")} style={{ ["--eg-insp-w" as string]: `${width}px` }}>
        <GraphToolbar />
        <main className="eg-main" aria-label="Engagement graph">
          {viewMode === "graph" ? <GraphCanvas /> : <EntityTable />}
          {narrow && !inspectorOpen && single ? (
            <Button className="eg-inspect-chip" icon="panel" onClick={() => useEngage.getState().setInspectorOpen(true)}>Inspect {single.label.length > 28 ? `${single.label.slice(0, 27)}…` : single.label}</Button>
          ) : null}
        </main>
        {inspectorOpen ? (
          <>
            {narrow ? <div className="eg-insp-backdrop" onClick={() => useEngage.getState().setInspectorOpen(false)} /> : (
              <div className="eg-resize" role="separator" aria-orientation="vertical" aria-label="Resize inspector" aria-valuemin={MIN_W} aria-valuemax={MAX_W} aria-valuenow={width}
                tabIndex={0} onPointerDown={startResize} onKeyDown={resizeKey} />
            )}
            <NodeInspector />
          </>
        ) : null}
        <ActivityBar />
        <ContextMenu />
        <DialogHost />
      </div>
    </ReactFlowProvider>
  );
}

export function NoEngagement({ onScan, onCreate, onAdopt, canScan, canCreate, canAdopt }: {
  onScan: () => void;
  onCreate: () => void;
  onAdopt: () => void;
  canScan: boolean;
  canCreate: boolean;
  canAdopt: boolean;
}) {
  return (
    <div className="eg-state">
      <EmptyState icon="crosshair" title="Scan a target to get started" action={
        <div className="kit-row-wrap" style={{ justifyContent: "center" }}>
          <Button variant="primary" icon="crosshair" onClick={onScan} disabledReason={canScan ? null : "Your role is not permitted to start scans."}>New scan</Button>
          <Button icon="upload" onClick={onAdopt} disabledReason={canCreate && canAdopt ? null : canCreate ? "No finished scan run has been written yet." : "Your role is not permitted to create engagements."}>Open a saved run…</Button>
          <Button icon="plus" onClick={onCreate} disabledReason={canCreate ? null : "Your role is not permitted to create engagements."}>Blank engagement</Button>
        </div>
      }>
        Paste the addresses you are authorized to scan. VulnMapAI finds services, ranks exploit candidates and looks up advisories, then shows them here.
      </EmptyState>
    </div>
  );
}
