// Bottom activity bar: operation status, connection, visible counts, zoom, save state and
// the persistent Generate Report action. It never depends on selection, viewport or filters.

import { useReactFlow, useStore } from "@xyflow/react";
import { useApp } from "../app-store.ts";
import { Icon } from "../icons.tsx";
import { Button, cx, IconButton } from "../ui.tsx";
import { useEngage } from "./engage-store.ts";
import { useGraphDerived } from "./GraphCanvas.tsx";
import { activeFilterCount, canvasNodes } from "./graph-model.ts";
import { useGraphView } from "./graph-view-store.ts";

function ZoomControls() {
  const rf = useReactFlow();
  const zoom = useStore((s) => Math.round(s.transform[2] * 100));
  const viewMode = useEngage((s) => s.viewMode);
  const off = viewMode !== "graph";
  return (
    <div className="eg-bar__zoom" role="group" aria-label="Zoom">
      <IconButton icon="minus" label="Zoom out" disabled={off} onClick={() => { void rf.zoomOut({ duration: 120 }); }} />
      <button type="button" className="eg-bar__zoomval kit-num" disabled={off} title="Reset zoom to 100%" aria-label={`Zoom ${zoom}%. Reset to 100%`} onClick={() => { void rf.zoomTo(1, { duration: 120 }); }}>{off ? "—" : `${zoom}%`}</button>
      <IconButton icon="plus" label="Zoom in" disabled={off} onClick={() => { void rf.zoomIn({ duration: 120 }); }} />
      <IconButton icon="fit" label="Fit graph" disabled={off} onClick={() => useGraphView.setState((s) => ({ fitRequest: s.fitRequest + 1 }))} />
    </div>
  );
}

function ActivityStatus() {
  const imports = useEngage((s) => s.imports);
  const reports = useEngage((s) => s.reports);
  const discoveries = useEngage((s) => s.discoveries);
  const scans = useEngage((s) => s.scans);
  const scanning = scans.find((d) => d.status === "running") || discoveries.find((d) => d.status === "running");
  const activeImport = imports.find((i) => ["pending", "processing", "committing"].includes(i.status));
  const review = imports.find((i) => i.status === "awaiting-review");
  const generating = reports.find((r) => r.status === "generating");
  const latest = imports[0];
  let icon = <Icon name="clock" />;
  let text = "No activity yet";
  let tone = "";
  let progress: number | null = null;
  let reviewShown = false;
  if (activeImport) { icon = <span className="kit-spinner" aria-hidden="true" />; text = `Importing ${activeImport.filename} — ${activeImport.stage}`; progress = activeImport.progress; }
  else if (generating) { icon = <span className="kit-spinner" aria-hidden="true" />; text = `Report “${generating.title}” — ${generating.stage}`; progress = generating.progress; }
  else if (scanning) { icon = <span className="kit-spinner" aria-hidden="true" />; text = `Scanning ${scanning.identifier} — ${scanning.stage}`; }
  else if (scans[0]?.status === "interrupted" || discoveries[0]?.status === "interrupted") { icon = <Icon name="alert" />; text = `A scan was interrupted — open activity to retry`; tone = "warn"; }
  else if (review) { icon = <Icon name="eye" />; text = `Import ${review.filename} is ready for review`; tone = "warn"; reviewShown = true; }
  else if (latest?.status === "failed") { icon = <Icon name="alert" />; text = `Import ${latest.filename} failed — engagement unchanged`; tone = "error"; }
  else if (latest?.status === "complete") { icon = <Icon name="check" />; text = latest.committedRevision ? `Imported ${latest.filename}: ${latest.counts.add} added, ${latest.counts.update} updated` : `Import ${latest.filename}: no changes`; }
  else if (latest?.status === "canceled") { icon = <Icon name="info" />; text = `Import ${latest.filename} canceled`; }
  return (
    <button type="button" className={cx("eg-bar__activity", tone && `is-${tone}`)} onClick={() => useEngage.getState().openDialog(review && reviewShown ? { type: "import", jobId: review.id } : { type: "activity" })}
      aria-label={`Activity: ${text}. Open activity`}>
      {icon}
      <span className="kit-ellipsis" role="status" aria-live="polite">{text}</span>
      {progress !== null ? <span className="eg-bar__progress" aria-hidden="true"><span style={{ width: `${progress}%` }} /></span> : null}
    </button>
  );
}

export function ActivityBar() {
  const graph = useEngage((s) => s.graph);
  const connection = useEngage((s) => s.connection);
  const filters = useEngage((s) => s.filters);
  const refreshError = useEngage((s) => s.refreshError);
  const reports = useEngage((s) => s.reports);
  const saveState = useGraphView((s) => s.saveState);
  const layoutBusy = useGraphView((s) => s.layoutBusy);
  const canDraft = useApp((s) => s.permissions.includes("report.draft"));
  const role = useApp((s) => s.user?.role);
  const { visibility } = useGraphDerived();
  const drawn = graph ? canvasNodes(graph.nodes) : [];
  const total = drawn.length;
  const hasAssets = drawn.some((n) => n.entityKind === "asset");
  const filterCount = activeFilterCount(filters);
  const hiddenByCollapse = visibility?.hiddenByCollapse.size ?? 0;

  // Always rendered. When it cannot run, it stays visible with the reason.
  const reportReason = !hasAssets ? "Add a target first: an empty engagement has nothing to report."
    : !canDraft && reports.length === 0 ? `Your role (${role}) cannot generate reports, and none exist yet.` : null;

  return (
    <footer className="eg-bar" aria-label="Activity and report">
      <ActivityStatus />
      <span className={cx("eg-bar__conn", `is-${connection}`)} title={connection === "live" ? "Receiving live updates" : "Live updates interrupted. Data shown is the last committed revision; reconnecting automatically."}>
        <span className="eg-bar__dot" aria-hidden="true" />{connection === "live" ? "Live" : connection === "connecting" ? "Connecting" : connection === "reconnecting" ? "Reconnecting" : "Offline"}
      </span>
      <span className="eg-bar__count" role="status">
        {visibility ? visibility.visible.size : 0} of {total} nodes shown
        {filterCount ? ` · ${filterCount} filter${filterCount === 1 ? "" : "s"}` : ""}{hiddenByCollapse ? ` · ${hiddenByCollapse} collapsed` : ""}
        {graph ? ` · rev ${graph.revision}` : ""}
      </span>
      {refreshError ? <Button small icon="refresh" variant="danger" onClick={() => { void useEngage.getState().refreshGraph(); }} title="The latest revision could not be loaded. The last committed revision is shown.">Refresh failed — retry</Button> : null}
      <span className="kit-grow" />
      <ZoomControls />
      <span className={cx("eg-bar__save", `is-${saveState}`)} role="status" title="Per-user view state: positions, pins, collapsed branches, viewport">
        {layoutBusy ? <><span className="kit-spinner" aria-hidden="true" />Arranging…</>
          : saveState === "saved" ? <><Icon name="check" size={14} />View saved</>
          : saveState === "error" ? <button type="button" className="eg-bar__retry" onClick={() => useGraphView.getState().retrySave()}><Icon name="alert" size={14} />View not saved — retry</button>
          : <><span className="kit-spinner" aria-hidden="true" />Saving view…</>}
      </span>
      <Button variant="primary" icon="report" className="eg-bar__report" disabledReason={reportReason}
        aria-describedby={reportReason ? "eg-report-reason" : undefined} onClick={() => useEngage.getState().openDialog({ type: "report" })}>Generate Report</Button>
      {reportReason ? <span id="eg-report-reason" className="kit-sr-only">{reportReason}</span> : null}
    </footer>
  );
}
