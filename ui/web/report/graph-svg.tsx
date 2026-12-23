// Static SVG rendering of a labelled graph snapshot, for reports and graph-view export.
// Colours come from --kr-* tokens; literal fallbacks apply only when the SVG is saved
// as a standalone file, where no stylesheet is present.

import type { GraphSnapshot } from "../../shared/contracts.ts";

const W = 212;
const H = 72;
const PAD = 24;

const KIND: Record<string, string> = {
  asset: "Target", service: "Service", technology: "Technology", endpoint: "Endpoint",
  observation: "Observation", finding: "Finding", evidence: "Evidence", remediation: "Remediation",
};

const STYLE = `
.gs-bg{fill:var(--kr-surface,#ffffff)}
.gs-node{fill:var(--kr-surface,#ffffff);stroke:var(--kr-border-strong,#aeb6c2);stroke-width:1.2}
.gs-node--asset{stroke:var(--kr-accent,#1d55c4);stroke-width:2}
.gs-kind{font:500 10px system-ui,sans-serif;fill:var(--kr-muted,#6b7482);letter-spacing:.04em;text-transform:uppercase}
.gs-label{font:700 12px system-ui,sans-serif;fill:var(--kr-text,#14171c)}
.gs-sub{font:400 10.5px system-ui,sans-serif;fill:var(--kr-secondary,#4f5764)}
.gs-edge{fill:none;stroke:var(--kr-border-strong,#aeb6c2);stroke-width:1.2}
.gs-edge--contradicts{stroke-dasharray:5 4}
.gs-arrow{fill:var(--kr-border-strong,#aeb6c2)}
.gs-rel{font:400 9.5px system-ui,sans-serif;fill:var(--kr-muted,#6b7482)}
.gs-relbg{fill:var(--kr-surface,#ffffff)}
.gs-sev--critical{fill:var(--kr-sev-critical,#b3261e)}
.gs-sev--high{fill:var(--kr-sev-high,#ee6b2d)}
.gs-sev--medium{fill:var(--kr-sev-medium,#e2ad0c)}
.gs-sev--low{fill:var(--kr-sev-low,#2a78d6)}
.gs-sev--informational{fill:var(--kr-sev-informational,#7a8699)}
.gs-sev--unknown{fill:var(--kr-sev-unknown,#9aa3b0)}
.gs-caption{font:400 11px system-ui,sans-serif;fill:var(--kr-secondary,#4f5764)}
`;

const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

/** Up to two lines, broken at a word boundary where possible. */
function wrap(text: string, max: number): string[] {
  if (text.length <= max) return [text];
  const cut = text.lastIndexOf(" ", max);
  const at = cut > max * 0.5 ? cut : max;
  return [text.slice(0, at).trimEnd(), clip(text.slice(at).trimStart(), max)];
}

export function GraphSnapshotSvg({ snapshot, standalone = false, title }: { snapshot: GraphSnapshot; standalone?: boolean; title?: string }) {
  const nodes = snapshot.nodes;
  if (nodes.length === 0) return null;
  const minX = Math.min(...nodes.map((n) => n.x));
  const minY = Math.min(...nodes.map((n) => n.y));
  const maxX = Math.max(...nodes.map((n) => n.x + W));
  const maxY = Math.max(...nodes.map((n) => n.y + H));
  const caption = standalone ? 34 : 0;
  const width = maxX - minX + PAD * 2;
  const height = maxY - minY + PAD * 2 + caption;
  const byId = new Map(nodes.map((n) => [n.id, { ...n, x: n.x - minX + PAD, y: n.y - minY + PAD }]));

  const edges = snapshot.edges.map((e, i) => {
    const s = byId.get(e.source), t = byId.get(e.target);
    if (!s || !t) return null;
    const dx = t.x - s.x, dy = t.y - s.y;
    let x1: number, y1: number, x2: number, y2: number, c1: [number, number], c2: [number, number];
    const sideBySide = t.x >= s.x + W || s.x >= t.x + W;
    if (!sideBySide && Math.abs(dy) >= H) {
      const down = dy > 0;
      x1 = s.x + W / 2; y1 = down ? s.y + H : s.y; x2 = t.x + W / 2; y2 = down ? t.y : t.y + H;
      const mid = (y1 + y2) / 2;
      c1 = [x1, mid]; c2 = [x2, mid];
    } else {
      const right = dx > 0;
      x1 = right ? s.x + W : s.x; y1 = s.y + H / 2; x2 = right ? t.x : t.x + W; y2 = t.y + H / 2;
      const mid = (x1 + x2) / 2;
      c1 = [mid, y1]; c2 = [mid, y2];
    }
    const label = e.relationship.replace(/-/g, " ");
    const lx = (x1 + x2) / 2, ly = (y1 + y2) / 2;
    const lw = label.length * 5.1 + 8;
    return (
      <g key={i}>
        <path className={`gs-edge gs-edge--${e.relationship}`} d={`M${x1},${y1} C${c1[0]},${c1[1]} ${c2[0]},${c2[1]} ${x2},${y2}`} markerEnd="url(#gs-arrow)" />
        <rect className="gs-relbg" x={lx - lw / 2} y={ly - 7} width={lw} height={13} rx={3} />
        <text className="gs-rel" x={lx} y={ly + 3} textAnchor="middle">{label}</text>
      </g>
    );
  });

  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox={`0 0 ${width} ${height}`} width={standalone ? width : undefined} height={standalone ? height : undefined}
      role="img" aria-label={title ?? `Graph snapshot with ${nodes.length} entities`} className="kr-graph-svg" preserveAspectRatio="xMidYMin meet">
      <style>{STYLE}</style>
      <defs>
        <marker id="gs-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path className="gs-arrow" d="M0,0 L10,5 L0,10 z" /></marker>
      </defs>
      <rect className="gs-bg" x={0} y={0} width={width} height={height} />
      {edges}
      {[...byId.values()].map((n) => (
        <g key={n.id} transform={`translate(${n.x},${n.y})`}>
          <rect className={`gs-node gs-node--${n.kind}`} width={W} height={H} rx={10} />
          {n.severity ? <rect className={`gs-sev--${n.severity}`} x={0} y={8} width={4} height={H - 16} rx={2} /> : null}
          <text className="gs-kind" x={14} y={17}>{KIND[n.kind] ?? n.kind}{n.severity ? ` · ${n.severity}` : ""}</text>
          {wrap(n.label, 29).map((line, i) => <text key={i} className="gs-label" x={14} y={33 + i * 14}>{line}</text>)}
          <text className="gs-sub" x={14} y={63}>{clip(n.sublabel, 34)}</text>
        </g>
      ))}
      {standalone ? (
        <text className="gs-caption" x={PAD} y={height - 12}>
          {clip(title ?? "Graph view", 90)} — {nodes.length} of {snapshot.totalNodes} entities drawn{snapshot.hiddenNodes ? `, ${snapshot.hiddenNodes} hidden or collapsed` : ""}
        </text>
      ) : null}
    </svg>
  );
}
