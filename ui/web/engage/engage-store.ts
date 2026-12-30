// Engagement session state: the committed graph read model, selection, panels, activity
// and the event stream. The graph shown is always a committed server revision.

import { create } from "zustand";
import type { EngageEvent, Engagement, GraphNode, GraphReadModel, ImportJob, ReportRecord } from "../../shared/contracts.ts";
import { api, ApiFailure, type DiscoveryJob, type ScanJob } from "../api.ts";
import { useApp, writeEngagePrefs } from "../app-store.ts";
import { DEFAULT_FILTERS, type Filters } from "./graph-model.ts";
import { useGraphView } from "./graph-view-store.ts";

export type InspectorTab = "overview" | "details" | "evidence" | "actions" | "history" | "notes" | "chat";
export type ToolPanel = "search" | "filter" | "layout" | "legend" | null;

export type DialogState =
  | { type: "new-engagement" }
  | { type: "add-target" }
  | { type: "import"; nodeId?: string; jobId?: string }
  | { type: "report"; templateId?: string; findingId?: string; reportId?: string }
  | { type: "activity" }
  | { type: "export" }
  | { type: "review-finding" | "edit-finding" | "assign-remediation" | "update-remediation" | "attach-evidence"
      | "link-evidence" | "record-finding" | "advisories" | "modules" | "redact-evidence" | "review-evidence" | "relevance" | "discovery" | "remove-target"; nodeId: string };

export type Connection = "connecting" | "live" | "reconnecting" | "offline";

interface EngageStore {
  engagementId: string | null;
  engagement: Engagement | null;
  status: "idle" | "loading" | "ready" | "error" | "reports-only";
  error: unknown;
  graph: GraphReadModel | null;
  /** A refresh failed; the last committed revision is still shown. */
  refreshError: unknown;
  selection: string[];
  inspectorTab: InspectorTab;
  inspectorOpen: boolean;
  viewMode: "graph" | "table";
  panel: ToolPanel;
  selectMode: boolean;
  search: string;
  filters: Filters;
  minimap: boolean;
  dialog: DialogState | null;
  contextMenu: { x: number; y: number; nodeId: string | null } | null;
  imports: ImportJob[];
  discoveries: DiscoveryJob[];
  scans: ScanJob[];
  reports: ReportRecord[];
  connection: Connection;
  /** Bumped whenever evidence or finding detail may have changed without a graph revision. */
  detailEpoch: number;
  focusRequest: { nodeIds: string[]; seq: number } | null;

  open: (engagementId: string) => Promise<void>;
  close: () => void;
  refreshGraph: () => Promise<void>;
  refreshLists: () => Promise<void>;
  select: (ids: string[], opts?: { focus?: boolean; tab?: InspectorTab }) => void;
  toggleSelect: (id: string) => void;
  setTab: (tab: InspectorTab) => void;
  setInspectorOpen: (open: boolean) => void;
  setViewMode: (mode: "graph" | "table") => void;
  setPanel: (panel: ToolPanel) => void;
  setSelectMode: (on: boolean) => void;
  setSearch: (q: string) => void;
  setFilters: (f: Filters) => void;
  setMinimap: (on: boolean) => void;
  openDialog: (dialog: DialogState | null) => void;
  openContextMenu: (menu: EngageStore["contextMenu"]) => void;
  focusNodes: (ids: string[]) => void;
  upsertImport: (job: ImportJob) => void;
  upsertDiscovery: (job: DiscoveryJob) => void;
  upsertScan: (job: ScanJob) => void;
  upsertReport: (report: ReportRecord) => void;
}

let source: EventSource | null = null;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let reconnectDelay = 1000;
let graphSeq = 0;
let refreshTimer: ReturnType<typeof setTimeout> | null = null;
let focusSeq = 0;

function closeStream() {
  if (source) { source.close(); source = null; }
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
}

export const useEngage = create<EngageStore>((set, get) => {
  /** Newer record wins; repeated or out-of-order events are ignored. */
  const newer = <T extends { updatedAt: string; progress: number }>(incoming: T, current: T | undefined) =>
    !current || incoming.updatedAt > current.updatedAt || (incoming.updatedAt === current.updatedAt && incoming.progress >= current.progress);

  const scheduleRefresh = () => {
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => { void get().refreshGraph(); }, 60);
  };

  const onEvent = (event: EngageEvent) => {
    const s = get();
    if (event.engagementId !== s.engagementId) return;
    switch (event.type) {
      case "notice":
        if ((event.payload as { connected?: boolean }).connected) {
          // (Re)connected: reconcile against the committed revision rather than trusting missed events.
          if (s.graph && event.revision > s.graph.revision) scheduleRefresh();
          void get().refreshLists();
        }
        break;
      case "engagement.revision":
        if (!s.graph || event.revision > s.graph.revision) scheduleRefresh();
        break;
      case "import.status": {
        const payload = event.payload as { import?: ImportJob; discovery?: DiscoveryJob; scan?: ScanJob };
        if (payload.import) get().upsertImport(payload.import);
        if (payload.discovery) {
          get().upsertDiscovery(payload.discovery);
          if (payload.discovery.status === "complete") scheduleRefresh();
        }
        if (payload.scan) {
          get().upsertScan(payload.scan);
          if (payload.scan.status === "complete") scheduleRefresh();
          // A finished scan writes a run directory; refresh the shared catalog so Compare can see it
          // without a page reload (it is otherwise loaded only at boot).
          if (payload.scan.status !== "running") void useApp.getState().refreshScanRuns();
        }
        break;
      }
      case "report.status": {
        const report = (event.payload as { report?: ReportRecord }).report;
        if (report) get().upsertReport(report);
        break;
      }
      case "evidence.updated":
      case "finding.status":
        set((cur) => ({ detailEpoch: cur.detailEpoch + 1 }));
        break;
      default:
        break;
    }
  };

  const connect = (engagementId: string) => {
    closeStream();
    if (typeof EventSource === "undefined") { set({ connection: "offline" }); return; }
    set({ connection: get().connection === "live" ? "reconnecting" : "connecting" });
    const es = new EventSource(api.eventsUrl(engagementId));
    source = es;
    es.onopen = () => { reconnectDelay = 1000; set({ connection: "live" }); };
    es.onmessage = (msg) => {
      try { onEvent(JSON.parse(msg.data) as EngageEvent); } catch { /* malformed event: ignore, state reconciles on next revision */ }
    };
    es.onerror = () => {
      if (source !== es) return;
      set({ connection: "reconnecting" });
      // Take over reconnection so backoff is bounded and the stream is re-authorized.
      es.close();
      source = null;
      reconnectTimer = setTimeout(() => { if (get().engagementId === engagementId) connect(engagementId); }, reconnectDelay);
      reconnectDelay = Math.min(reconnectDelay * 2, 15_000);
    };
  };

  return {
    engagementId: null, engagement: null, status: "idle", error: null, graph: null, refreshError: null,
    selection: [], inspectorTab: "overview", inspectorOpen: true, viewMode: "graph", panel: null, selectMode: false,
    search: "", filters: DEFAULT_FILTERS, minimap: false, dialog: null, contextMenu: null,
    imports: [], discoveries: [], scans: [], reports: [], connection: "connecting", detailEpoch: 0, focusRequest: null,

    open: async (engagementId) => {
      closeStream();
      graphSeq++;
      useGraphView.getState().reset();
      set({
        engagementId, engagement: null, status: "loading", error: null, graph: null, refreshError: null, selection: [],
        inspectorTab: "overview", search: "", filters: DEFAULT_FILTERS, dialog: null, contextMenu: null,
        imports: [], discoveries: [], scans: [], reports: [],
        panel: null, connection: "connecting",
      });
      try {
        const engagement = await api.engagement(engagementId);
        if (get().engagementId !== engagementId) return;
        writeEngagePrefs({ lastEngagementId: engagementId });
        if (engagement.access === "reports-only") {
          const reports = await api.reports(engagementId);
          if (get().engagementId !== engagementId) return;
          set({ engagement, reports, status: "reports-only" });
          connect(engagementId);
          return;
        }
        const [graph, imports, discoveries, scans, reports] = await Promise.all([
          api.graph(engagementId), api.imports(engagementId), api.discoveries(engagementId), api.scans(engagementId), api.reports(engagementId),
        ]);
        if (get().engagementId !== engagementId) return;
        set({ engagement, graph, imports, discoveries, scans, reports, status: "ready" });
        const view = useGraphView.getState();
        void view.reconcile(graph);
        void view.load(engagementId);
        connect(engagementId);
      } catch (err) {
        if (get().engagementId === engagementId) set({ status: "error", error: err });
      }
    },

    close: () => {
      closeStream();
      graphSeq++;
      useGraphView.getState().reset();
      set({ engagementId: null, engagement: null, status: "idle", graph: null, selection: [], dialog: null, contextMenu: null });
    },

    refreshGraph: async () => {
      const engagementId = get().engagementId;
      if (!engagementId || get().status !== "ready") return;
      const seq = ++graphSeq;
      try {
        const [graph, engagement] = await Promise.all([api.graph(engagementId), api.engagement(engagementId)]);
        // Ignore a response that was overtaken, or that is older than what is shown.
        if (seq !== graphSeq || get().engagementId !== engagementId) return;
        const current = get().graph;
        if (current && graph.revision < current.revision) return;
        const ids = new Set(graph.nodes.map((n) => n.id));
        set((s) => ({ graph, engagement, refreshError: null, selection: s.selection.filter((id) => ids.has(id)) }));
        void useGraphView.getState().reconcile(graph);
      } catch (err) {
        if (seq === graphSeq && get().engagementId === engagementId) {
          set({ refreshError: err });
          if (err instanceof ApiFailure && err.kind === "forbidden") set({ status: "reports-only", graph: null });
        }
      }
    },

    refreshLists: async () => {
      const engagementId = get().engagementId;
      if (!engagementId) return;
      try {
        const reports = await api.reports(engagementId);
        if (get().engagementId !== engagementId) return;
        if (get().status === "reports-only") { set({ reports }); return; }
        const [imports, discoveries, scans] = await Promise.all([api.imports(engagementId), api.discoveries(engagementId), api.scans(engagementId)]);
        if (get().engagementId === engagementId) set({ imports, discoveries, scans, reports });
      } catch { /* the lists refresh again on the next event */ }
    },

    select: (ids, opts) => {
      const cur = get().selection;
      const same = cur.length === ids.length && cur.every((id, i) => id === ids[i]);
      const patch: Partial<EngageStore> = {};
      if (!same) patch.selection = ids;
      if (opts?.tab) patch.inspectorTab = opts.tab;
      if (ids.length && opts?.tab) patch.inspectorOpen = true;
      if (Object.keys(patch).length) set(patch);
      if (opts?.focus && ids.length) get().focusNodes(ids);
    },
    toggleSelect: (id) => set((s) => ({ selection: s.selection.includes(id) ? s.selection.filter((x) => x !== id) : [...s.selection, id] })),
    setTab: (inspectorTab) => set({ inspectorTab, inspectorOpen: true }),
    setInspectorOpen: (inspectorOpen) => { writeEngagePrefs({ inspectorOpen }); set({ inspectorOpen }); },
    setViewMode: (viewMode) => set({ viewMode, contextMenu: null }),
    setPanel: (panel) => set((s) => ({ panel: s.panel === panel ? null : panel })),
    setSelectMode: (selectMode) => set({ selectMode }),
    setSearch: (search) => set({ search }),
    setFilters: (filters) => set({ filters }),
    setMinimap: (minimap) => { writeEngagePrefs({ minimap }); set({ minimap }); },
    openDialog: (dialog) => set({ dialog, contextMenu: null }),
    openContextMenu: (contextMenu) => set({ contextMenu }),
    focusNodes: (nodeIds) => set({ focusRequest: { nodeIds, seq: ++focusSeq } }),

    upsertImport: (job) => set((s) => {
      const current = s.imports.find((i) => i.id === job.id);
      if (!newer(job, current)) return s;
      return { imports: current ? s.imports.map((i) => (i.id === job.id ? job : i)) : [job, ...s.imports] };
    }),
    upsertDiscovery: (job) => set((s) => {
      const current = s.discoveries.find((d) => d.id === job.id);
      return {
        discoveries: current
          ? s.discoveries.map((d) => (d.id === job.id ? job : d))
          : [job, ...s.discoveries],
      };
    }),
    upsertScan: (job) => set((s) => {
      const current = s.scans.find((d) => d.id === job.id);
      return { scans: current ? s.scans.map((d) => (d.id === job.id ? job : d)) : [job, ...s.scans] };
    }),
    upsertReport: (report) => set((s) => {
      const current = s.reports.find((r) => r.id === report.id);
      if (current && (report.revision < current.revision || !newer(report, current))) return s;
      return { reports: current ? s.reports.map((r) => (r.id === report.id ? report : r)) : [report, ...s.reports] };
    }),
  };
});

export function discoveryRunningFor(nodeId: string | null | undefined, discoveries: DiscoveryJob[]): boolean {
  return !!nodeId && discoveries.some((d) => d.nodeId === nodeId && d.status === "running");
}

/** True while a New-scan job that covers this asset node is still running. */
export function scanRunningFor(nodeId: string | null | undefined, scans: ScanJob[]): boolean {
  return !!nodeId && scans.some((s) => s.status === "running" && (s.nodeIds ?? []).includes(nodeId));
}

/** An asset node counts as scanning while either a discovery or a New-scan job is working on it. */
export function assetScanningFor(
  nodeId: string | null | undefined,
  discoveries: DiscoveryJob[],
  scans: ScanJob[],
): boolean {
  return discoveryRunningFor(nodeId, discoveries) || scanRunningFor(nodeId, scans);
}

export function nodeById(graph: GraphReadModel | null, id: string | null | undefined): GraphNode | null {
  if (!graph || !id) return null;
  return graph.nodes.find((n) => n.id === id) ?? null;
}

/** After a successful write: show the committed result without waiting for the event stream. */
export async function afterWrite(): Promise<void> {
  await useEngage.getState().refreshGraph();
  useEngage.setState((s) => ({ detailEpoch: s.detailEpoch + 1 }));
}
