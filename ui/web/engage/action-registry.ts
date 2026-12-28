// Closed catalog of reviewed, context-sensitive actions (spec sections 5.1 and 6.1).
// The context menu and the inspector's Actions tab both read this registry, so labels,
// descriptions and eligibility are identical in both places.
//
// Every action either changes what is shown, or opens a form that records an operator
// decision or evidence. None of them contacts an asset, runs a command or starts a test.

import { evidenceRelationshipsFor, type EntityKind, type GraphNode, type Permission, type Role } from "../../shared/contracts.ts";
import type { Capabilities } from "../api.ts";
import type { IconName } from "../icons.tsx";
import { useApp } from "../app-store.ts";
import { useEngage, type DialogState } from "./engage-store.ts";
import { useGraphView } from "./graph-view-store.ts";

export type ActionGroup = "Review" | "Evidence" | "Record" | "View";

export interface ActionContext {
  node: GraphNode;
  role: Role;
  can: (permission: Permission) => boolean;
  capabilities: Capabilities | null;
  collapsed: boolean;
  pinned: boolean;
  childCount: number;
}

export interface ActionDef {
  id: string;
  label: string | ((ctx: ActionContext) => string);
  description: string;
  icon: IconName;
  group: ActionGroup;
  kinds: readonly EntityKind[] | "any";
  /** Returns why the action is unavailable, or null when it can run. */
  unavailable: (ctx: ActionContext) => string | null;
  run: (ctx: ActionContext) => void;
}

const needs = (permission: Permission, what: string) => (ctx: ActionContext) =>
  ctx.can(permission) ? null : `Your role (${ctx.role}) is not permitted to ${what}.`;

type NodeDialog = Extract<DialogState, { nodeId: string }>["type"];
const dialog = (type: NodeDialog) => (ctx: ActionContext) =>
  useEngage.getState().openDialog({ type, nodeId: ctx.node.id } as DialogState);

const tab = (name: "overview" | "details" | "evidence" | "history" | "notes") => (ctx: ActionContext) =>
  useEngage.getState().select([ctx.node.id], { tab: name });

export const ACTIONS: ActionDef[] = [
  // ----- Review
  {
    id: "discovery.run", label: "Start discovery", description: "Start a reviewed, non-intrusive nmap discovery run for this target: open ports, then service versions.", icon: "crosshair", group: "Review", kinds: ["asset"],
    unavailable: (ctx) => (ctx.capabilities && ctx.capabilities.discovery.length > 0
      ? needs("import.run", "start discovery operations")(ctx)
      : ctx.capabilities?.discoveryUnavailableReason ?? "Eligibility for discovery could not be established."),
    run: dialog("discovery"),
  },
  { id: "asset.details", label: "Asset details", description: "Open identifier, scope association and observation summary.", icon: "info", group: "Review", kinds: ["asset"], unavailable: () => null, run: tab("details") },
  { id: "asset.scope-review", label: "Review scope", description: "Show which permitted-asset entry covers this target.", icon: "shield", group: "Review", kinds: ["asset"], unavailable: () => null, run: tab("overview") },
  { id: "import.results", label: "Import results", description: "Import an operator-produced result artifact or a synthetic fixture for this target.", icon: "upload", group: "Record", kinds: ["asset"], unavailable: needs("import.run", "import results"), run: (ctx) => useEngage.getState().openDialog({ type: "import", nodeId: ctx.node.id }) },
  {
    id: "asset.remove", label: "Remove target", description: "Delete this target and every service, observation and finding recorded beneath it on the graph.", icon: "x",
    group: "Record", kinds: ["asset"], unavailable: needs("asset.add", "remove targets"), run: dialog("remove-target"),
  },
  { id: "history.observations", label: "Observation history", description: "Inspect the immutable source observations behind the current summary.", icon: "clock", group: "Review", kinds: ["service", "technology", "endpoint"], unavailable: () => null, run: tab("history") },
  { id: "service.metadata", label: "Review metadata", description: "Open protocol, product, version and confidence with provenance.", icon: "info", group: "Review", kinds: ["service", "technology", "endpoint"], unavailable: () => null, run: tab("details") },
  {
    id: "technology.modules", label: "Metasploit modules", description: "List the Metasploit modules that mention this technology, with the version match and relevance. Record one as a reference, or authorize one to run.", icon: "crosshair", group: "Review", kinds: ["technology", "service"],
    unavailable: (ctx) => {
      const e = ctx.node.entity;
      const product = e.kind === "technology" ? e.name : e.kind === "service" ? e.product : null;
      if (!product) return "No product has been observed here, so no module can be matched.";
      return ctx.capabilities && ctx.capabilities.execution.length === 0
        ? ctx.capabilities.executionUnavailableReason || null
        : null;
    },
    run: dialog("modules"),
  },
  {
    id: "advisory.correlate", label: (ctx) => (ctx.node.entityKind === "technology" ? "Inspect vendor advisories" : "Correlate advisory references"),
    description: "List attributed advisory references that match the observed product. A match is a reference, not a test of exploitability.", icon: "search", group: "Review", kinds: ["service", "technology"],
    unavailable: (ctx) => {
      const e = ctx.node.entity;
      const product = e.kind === "technology" ? e.name : e.kind === "service" ? e.product : null;
      return product ? null : "No product has been observed for this service, so there is nothing to correlate.";
    },
    run: dialog("advisories"),
  },
  { id: "observation.original", label: "Inspect original result", description: "Open the preserved source artifact this observation was normalized from.", icon: "file", group: "Review", kinds: ["observation"],
    unavailable: (ctx) => (ctx.node.entity.kind === "observation" && ctx.node.entity.artifactEvidenceId ? null : "This observation has no preserved source artifact."), run: tab("evidence") },
  { id: "observation.relevance", label: "Mark relevance", description: "Record whether this observation is relevant to the assessment. The recorded value itself stays unchanged.", icon: "check", group: "Review", kinds: ["observation"], unavailable: needs("note.write", "mark observation relevance"), run: dialog("relevance") },
  { id: "finding.advisory", label: "Inspect advisory and rationale", description: "Open references, severity rationale and limitations.", icon: "info", group: "Review", kinds: ["finding"], unavailable: () => null, run: tab("details") },
  { id: "finding.review", label: "Update validation status", description: "Record a validation decision and disposition with a rationale. Confirmation needs supporting evidence or a reviewer decision.", icon: "state-confirmed", group: "Review", kinds: ["finding"], unavailable: needs("finding.review", "record validation decisions"), run: dialog("review-finding") },
  { id: "finding.edit", label: "Edit severity and description", description: "Change severity with a rationale, or correct the description, impact and recommendation.", icon: "note", group: "Review", kinds: ["finding"], unavailable: needs("finding.write", "edit findings"), run: dialog("edit-finding") },
  { id: "finding.assign-remediation", label: "Assign remediation", description: "Create a remediation record with recommendation, owner and due date.", icon: "wrench", group: "Review", kinds: ["finding"], unavailable: needs("remediation.write", "assign remediation"), run: dialog("assign-remediation") },
  { id: "finding.report", label: "Single-finding report", description: "Open the report dialog with the single finding template and this finding as scope.", icon: "report", group: "Review", kinds: ["finding"], unavailable: needs("report.draft", "generate reports"),
    run: (ctx) => useEngage.getState().openDialog({ type: "report", templateId: "single-finding", findingId: ctx.node.entityId }) },
  { id: "remediation.update", label: "Change owner, deadline or status", description: "Update the remediation record. Resolving requires a recorded outcome.", icon: "wrench", group: "Review", kinds: ["remediation"], unavailable: needs("remediation.write", "update remediation"), run: dialog("update-remediation") },

  // ----- Evidence
  { id: "evidence.preview", label: "Preview safely", description: "Show the artifact as inert text or an image. Evidence is never rendered as markup.", icon: "eye", group: "Evidence", kinds: ["evidence"], unavailable: () => null, run: tab("evidence") },
  { id: "evidence.verify", label: "Verify identity and hash", description: "Recompute the SHA-256 of the stored bytes and compare it with the recorded hash.", icon: "shield", group: "Evidence", kinds: ["evidence"], unavailable: () => null, run: tab("evidence") },
  { id: "evidence.review", label: "Review for release", description: "Approve the artifact for use in reports, or restrict it.", icon: "state-confirmed", group: "Evidence", kinds: ["evidence"], unavailable: needs("evidence.review", "review evidence"), run: dialog("review-evidence") },
  { id: "evidence.redact", label: "Mark redaction", description: "Flag that redaction is required, or create a redacted derivative. The original is kept unchanged.", icon: "lock", group: "Evidence", kinds: ["evidence"], unavailable: needs("evidence.redact", "mark redaction"), run: dialog("redact-evidence") },
  {
    id: "evidence.attach", label: (ctx) => (ctx.node.entityKind === "remediation" ? "Link verification evidence" : "Attach evidence"),
    description: "Record a supporting, contradicting or descriptive artifact for this entity. The bytes are hashed and preserved.", icon: "file", group: "Evidence",
    kinds: ["asset", "service", "technology", "endpoint", "observation", "finding", "remediation"],
    unavailable: needs("evidence.add", "add evidence"), run: dialog("attach-evidence"),
  },
  {
    id: "evidence.link", label: "Link existing evidence", description: "Relate evidence already in the engagement to this entity.", icon: "link", group: "Evidence",
    kinds: ["asset", "service", "technology", "endpoint", "observation", "finding", "remediation"],
    unavailable: (ctx) => needs("evidence.add", "link evidence")(ctx)
      ?? (ctx.node.entityKind !== "remediation" && evidenceRelationshipsFor(ctx.node.entityKind).length === 0 ? "Evidence cannot be linked to this kind of entity." : null),
    run: dialog("link-evidence"),
  },

  // ----- Record
  { id: "finding.record", label: "Record potential finding", description: "Enter a finding manually against this entity. It starts as potential until reviewed.", icon: "alert", group: "Record", kinds: ["asset", "service", "technology", "endpoint", "observation"], unavailable: needs("finding.write", "record findings"), run: dialog("record-finding") },
  { id: "note.add", label: (ctx) => (ctx.node.entityKind === "evidence" ? "Annotate" : "Add note"), description: "Write an operator note. Author and time are kept in the history.", icon: "note", group: "Record", kinds: "any", unavailable: needs("note.write", "add notes"), run: tab("notes") },

  // ----- View (layout only; never changes assessment data)
  { id: "view.center", label: "Center on node", description: "Move the viewport to this node.", icon: "crosshair", group: "View", kinds: "any", unavailable: () => (useEngage.getState().viewMode === "graph" ? null : "Switch to the graph view to move the viewport."), run: (ctx) => useEngage.getState().focusNodes([ctx.node.id]) },
  {
    id: "view.collapse", label: (ctx) => (ctx.collapsed ? "Expand branch" : "Collapse branch"), description: "Hide or show everything below this node. Collapsed entities stay in the engagement.", icon: "chevron-down", group: "View", kinds: "any",
    unavailable: (ctx) => (ctx.childCount > 0 ? null : "This node has nothing below it."), run: (ctx) => useGraphView.getState().toggleCollapse(ctx.node.id),
  },
  { id: "view.pin", label: (ctx) => (ctx.pinned ? "Unpin position" : "Pin position"), description: "Pinned nodes keep their position when the layout is recomputed.", icon: "pin", group: "View", kinds: "any", unavailable: () => null, run: (ctx) => useGraphView.getState().setPinned([ctx.node.id], !ctx.pinned) },
];

export const GROUP_ORDER: ActionGroup[] = ["Review", "Evidence", "Record", "View"];

export interface ResolvedAction { def: ActionDef; label: string; reason: string | null }

export function actionsFor(ctx: ActionContext): ResolvedAction[] {
  return ACTIONS
    .filter((a) => a.kinds === "any" || a.kinds.includes(ctx.node.entityKind))
    .map((def) => ({ def, label: typeof def.label === "function" ? def.label(ctx) : def.label, reason: def.unavailable(ctx) }));
}

/** Build the action context for a node from current store state. */
export function contextFor(node: GraphNode): ActionContext {
  const app = useApp.getState();
  const view = useGraphView.getState();
  return {
    node,
    role: app.user?.role ?? "reader",
    can: app.can,
    capabilities: app.capabilities,
    collapsed: view.collapsed.includes(node.id),
    pinned: view.pinned.includes(node.id),
    childCount: view.hierarchy?.children.get(node.id)?.length ?? 0,
  };
}
