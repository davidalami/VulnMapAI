// Presentation of domain entities for nodes, tables and the inspector.
// Renderer-independent: returns plain data, no React Flow or DOM types.

import type { Entity, EntityKind, GraphNode, Severity } from "../../shared/contracts.ts";
import { formatBytes, formatDate, titleCase } from "../format.ts";

export const KIND_LABEL: Record<EntityKind, string> = {
  asset: "Target", service: "Service", technology: "Technology", endpoint: "Endpoint",
  observation: "Observation", finding: "Finding", evidence: "Evidence", remediation: "Remediation",
};

export const KIND_PLURAL: Record<EntityKind, string> = {
  asset: "Targets", service: "Services", technology: "Technologies", endpoint: "Endpoints",
  observation: "Observations", finding: "Findings", evidence: "Evidence", remediation: "Remediation",
};

export interface NodePresentation {
  kind: EntityKind;
  kindLabel: string;
  title: string;
  /** One short secondary line. Detail belongs in the inspector. */
  subtitle: string;
  severity: Severity | null;
  /** Full description for assistive technology. */
  ariaLabel: string;
}

export function presentEntity(entity: Entity, label: string, opts?: { assetScanning?: boolean }): NodePresentation {
  const kind = entity.kind;
  const base = { kind, kindLabel: KIND_LABEL[kind], title: label, severity: null as Severity | null };
  switch (entity.kind) {
    case "asset": {
      if (opts?.assetScanning) {
        return { ...base, subtitle: "Target · Scanning..", ariaLabel: `Target ${label}, scanning in progress` };
      }
      const subtitle = entity.lastObservedAt ? `Target · observed ${formatDate(entity.lastObservedAt)}` : "Target · no results yet";
      return { ...base, subtitle, ariaLabel: `Target ${label}, ${entity.lastObservedAt ? `last observed ${formatDate(entity.lastObservedAt)}` : "no results yet"}` };
    }
    case "service": {
      const what = [entity.name, [entity.product, entity.version].filter(Boolean).join(" ")].filter(Boolean).join(" · ") || "service not identified";
      return { ...base, subtitle: `${what} · conf. ${entity.confidence}`, ariaLabel: `Service ${label}, ${what}, confidence ${entity.confidence}` };
    }
    case "technology":
      return { ...base, subtitle: `${entity.version ? "Technology" : "Version unknown"} · conf. ${entity.confidence}`, ariaLabel: `Technology ${label}, ${entity.version ? "" : "version unknown, "}confidence ${entity.confidence}` };
    case "endpoint": {
      const status = entity.statusCode === null ? "status unknown" : `HTTP ${entity.statusCode}`;
      const size = entity.contentLength === null ? "" : ` · ${formatBytes(entity.contentLength)}`;
      return { ...base, subtitle: `${status}${size}`, ariaLabel: `Endpoint ${label}, ${status}` };
    }
    case "observation":
      return { ...base, subtitle: `${entity.tool} · ${formatDate(entity.observedAt)}${entity.status !== "recorded" ? ` · ${entity.status}` : ""}`, ariaLabel: `Observation ${label}, recorded ${formatDate(entity.observedAt)}, ${entity.status}` };
    case "finding": {
      const state = [titleCase(entity.validation), entity.disposition !== "active" ? titleCase(entity.disposition) : null, entity.remediationStatus === "resolved" ? "Resolved" : null].filter(Boolean).join(" · ");
      return { ...base, severity: entity.severity, subtitle: state, ariaLabel: `Finding ${label}, severity ${entity.severity}, validation ${entity.validation}, remediation ${entity.remediationStatus}` };
    }
    case "evidence": {
      const type = entity.mediaType.split("/").pop() ?? "artifact";
      const flags = [entity.reviewState === "approved" ? "approved" : entity.reviewState === "restricted" ? "restricted" : "unreviewed",
        entity.redaction.state === "required" ? "redaction required" : entity.redaction.state === "redacted" ? "redacted" : null,
        entity.available ? null : "unavailable"].filter(Boolean).join(" · ");
      return { ...base, subtitle: `${type} · ${formatDate(entity.importedAt)} · ${flags}`, ariaLabel: `Evidence ${label}, ${type}, ${flags}` };
    }
    case "remediation":
      return { ...base, subtitle: `${titleCase(entity.status)} · ${entity.owner ?? "no owner"}`, ariaLabel: `Remediation ${label}, status ${entity.status}, owner ${entity.owner ?? "not assigned"}` };
  }
}

export function presentNode(node: GraphNode, opts?: { assetScanning?: boolean }): NodePresentation {
  return presentEntity(node.entity, node.label, opts);
}

export function kindCounts(nodes: GraphNode[]): Record<EntityKind, number> {
  const out = { asset: 0, service: 0, technology: 0, endpoint: 0, observation: 0, finding: 0, evidence: 0, remediation: 0 };
  for (const n of nodes) out[n.entityKind]++;
  return out;
}
