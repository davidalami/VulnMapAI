// Custom node renderer. Shows only high-value information; detail lives in the inspector.

import { memo } from "react";
import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Icon, KIND_ICON, SEVERITY_ICON } from "../icons.tsx";
import { cx } from "../ui.tsx";
import { titleCase } from "../format.ts";
import type { NodePresentation } from "./entity-presenters.ts";
import { useGraphView } from "./graph-view-store.ts";

export interface EngageNodeData extends Record<string, unknown> {
  present: NodePresentation;
  direction: "DOWN" | "RIGHT";
  pinned: boolean;
  collapsed: boolean;
  childCount: number;
  hiddenCount: number;
  dim: boolean;
  match: boolean;
  noteCount: number;
  flag: "redaction" | "restricted" | "unavailable" | "resolved" | null;
}

export type EngageNode = Node<EngageNodeData, "entity">;

function GraphNodeView({ id, data, selected }: NodeProps<EngageNode>) {
  const p = data.present;
  const down = data.direction === "DOWN";
  return (
    <div
      className={cx("eg-node", `eg-node--${p.kind}`, p.severity && `eg-node--sev-${p.severity}`, selected && "is-selected",
        data.dim && "is-dim", data.match && "is-match", data.collapsed && "is-collapsed")}
    >
      <Handle type="target" position={down ? Position.Top : Position.Left} isConnectable={false} />
      <span className="eg-node__icon" aria-hidden="true"><Icon name={KIND_ICON[p.kind]} size={17} /></span>
      <span className="eg-node__body">
        <span className="eg-node__title" title={p.title}>{p.title}</span>
        <span className="eg-node__meta">
          {p.severity ? (
            <span className={cx("eg-node__sev", `eg-node__sev--${p.severity}`)}>
              <Icon name={SEVERITY_ICON[p.severity]} size={12} />{titleCase(p.severity)}
            </span>
          ) : null}
          <span className="eg-node__sub">{p.subtitle}</span>
        </span>
      </span>
      <span className="eg-node__flags" aria-hidden="true">
        {data.flag === "resolved" ? <span className="eg-node__flag eg-node__flag--ok" title="Remediation resolved"><Icon name="state-resolved" size={13} /></span> : null}
        {data.flag === "redaction" ? <span className="eg-node__flag eg-node__flag--warn" title="Redaction required"><Icon name="alert" size={13} /></span> : null}
        {data.flag === "restricted" ? <span className="eg-node__flag eg-node__flag--warn" title="Restricted"><Icon name="lock" size={13} /></span> : null}
        {data.flag === "unavailable" ? <span className="eg-node__flag eg-node__flag--warn" title="Artifact bytes unavailable"><Icon name="alert" size={13} /></span> : null}
        {data.noteCount > 0 ? <span className="eg-node__flag" title={`${data.noteCount} note${data.noteCount === 1 ? "" : "s"}`}><Icon name="note" size={13} /></span> : null}
        {data.pinned ? <span className="eg-node__flag" title="Pinned position"><Icon name="pin" size={13} /></span> : null}
      </span>
      {data.childCount > 0 ? (
        <button
          type="button"
          className={cx("eg-node__toggle nodrag nopan", down ? "eg-node__toggle--down" : "eg-node__toggle--right")}
          aria-expanded={!data.collapsed}
          aria-label={data.collapsed ? `Expand branch, ${data.hiddenCount} hidden` : "Collapse branch"}
          title={data.collapsed ? `Expand (${data.hiddenCount} hidden)` : "Collapse branch"}
          onClick={(e) => { e.stopPropagation(); useGraphView.getState().toggleCollapse(id); }}
        >
          {data.collapsed ? `+${data.hiddenCount}` : <Icon name={down ? "chevron-up" : "chevron-left"} size={12} />}
        </button>
      ) : null}
      <Handle type="source" position={down ? Position.Bottom : Position.Right} isConnectable={false} />
    </div>
  );
}

export const GraphNodeComponent = memo(GraphNodeView);
