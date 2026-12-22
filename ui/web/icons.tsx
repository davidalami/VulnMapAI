// Local icon set (24px grid, stroked). Kept in-repo so no icon package or CDN is needed.

import type { ReactNode, SVGProps } from "react";
import type { EntityKind, Severity } from "../shared/contracts.ts";

const P = (d: string) => <path d={d} />;
const C = (cx: number, cy: number, r: number) => <circle cx={cx} cy={cy} r={r} />;
const R = (x: number, y: number, w: number, h: number, rx = 1.5) => <rect x={x} y={y} width={w} height={h} rx={rx} />;

const ICONS = {
  plus: P("M12 5v14M5 12h14"),
  minus: P("M5 12h14"),
  x: P("M6 6l12 12M18 6L6 18"),
  check: P("M5 12.5l4.5 4.5L19 7.5"),
  search: <>{C(11, 11, 6.5)}{P("M16 16l4.5 4.5")}</>,
  filter: P("M4 5h16l-6.2 7.4V19l-3.6-1.8v-4.8z"),
  cursor: P("M6 4l12 7-5.2 1.6L11 18z"),
  layout: <>{R(9, 3, 6, 5)}{R(3, 16, 6, 5)}{R(15, 16, 6, 5)}{P("M12 8v4M6 16v-2a2 2 0 012-2h8a2 2 0 012 2v2")}</>,
  fit: P("M4 9V5a1 1 0 011-1h4M15 4h4a1 1 0 011 1v4M20 15v4a1 1 0 01-1 1h-4M9 20H5a1 1 0 01-1-1v-4"),
  undo: P("M8 6L3 11l5 5M3 11h11a5 5 0 010 10h-3"),
  redo: P("M16 6l5 5-5 5M21 11H10a5 5 0 000 10h3"),
  pin: P("M12 17v5M8 3h8l-1 6 3 4H6l3-4z"),
  "chevron-down": P("M6 9l6 6 6-6"),
  "chevron-up": P("M6 15l6-6 6 6"),
  "chevron-right": P("M9 6l6 6-6 6"),
  "chevron-left": P("M15 6l-6 6 6 6"),
  download: P("M12 4v11M7 11l5 5 5-5M5 20h14"),
  upload: P("M12 16V5M7 9l5-5 5 5M5 20h14"),
  report: P("M7 3h7l5 5v13H7zM14 3v5h5M10 13h6M10 17h6"),
  sun: <>{C(12, 12, 4)}{P("M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4")}</>,
  moon: P("M20 14.5A8 8 0 019.5 4a8 8 0 1010.5 10.5z"),
  table: <>{R(3, 4, 18, 16, 2)}{P("M3 10h18M3 15h18M9 4v16")}</>,
  graph: <>{C(6, 12, 2.5)}{C(18, 6, 2.5)}{C(18, 18, 2.5)}{P("M8.2 10.9l7.6-3.8M8.2 13.1l7.6 3.8")}</>,
  info: <>{C(12, 12, 9)}{P("M12 11v5M12 8h.01")}</>,
  alert: P("M12 4l9 16H3zM12 10v4M12 17h.01"),
  more: <>{C(6, 12, 1)}{C(12, 12, 1)}{C(18, 12, 1)}</>,
  map: <>{R(3, 5, 18, 14, 2)}{R(12, 11, 6, 5, 1)}</>,
  legend: <>{C(5, 6, 1.2)}{C(5, 12, 1.2)}{C(5, 18, 1.2)}{P("M9 6h11M9 12h11M9 18h11")}</>,
  lock: <>{R(5, 11, 14, 9, 2)}{P("M8 11V8a4 4 0 018 0v3")}</>,
  eye: <>{P("M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z")}{C(12, 12, 2.5)}</>,
  server: <>{R(4, 4, 16, 6)}{R(4, 14, 16, 6)}{P("M8 7h.01M8 17h.01")}</>,
  plug: P("M9 3v5M15 3v5M7 8h10v4a5 5 0 01-10 0zM12 17v4"),
  layers: P("M12 3l9 5-9 5-9-5zM3 13l9 5 9-5"),
  link: P("M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"),
  file: P("M7 3h7l5 5v13H7zM14 3v5h5"),
  wrench: P("M14.5 6.5a4 4 0 00-5.3 5.3L3.5 17.5l3 3 5.7-5.7a4 4 0 005.3-5.3l-2.8 2.8-2.2-.6-.6-2.2z"),
  note: P("M5 4h14v12l-4 4H5zM15 20v-4h4"),
  clock: <>{C(12, 12, 9)}{P("M12 7v5l3 2")}</>,
  user: <>{C(12, 8, 3.5)}{P("M5 20a7 7 0 0114 0")}</>,
  refresh: P("M20 11a8 8 0 10-2.3 5.7M20 5v6h-6"),
  external: P("M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h5"),
  shield: P("M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"),
  panel: <>{R(3, 4, 18, 16, 2)}{P("M15 4v16")}</>,
  crosshair: <>{C(12, 12, 7)}{P("M12 2v4M12 18v4M2 12h4M18 12h4")}</>,
  print: <>{P("M7 8V3h10v5M7 17H5a2 2 0 01-2-2v-5a2 2 0 012-2h14a2 2 0 012 2v5a2 2 0 01-2 2h-2")}{R(7, 14, 10, 7, 1)}</>,
  // Severity and state shapes: each state has its own outline so colour is never the only cue.
  "sev-critical": P("M8.5 3h7L21 8.5v7L15.5 21h-7L3 15.5v-7zM12 8v5M12 16h.01"),
  "sev-high": P("M12 4l9 16H3zM12 10v4M12 17h.01"),
  "sev-medium": P("M12 3l9 9-9 9-9-9zM12 9v3.5M12 15h.01"),
  "sev-low": <>{C(12, 12, 8.5)}{P("M12 8v8M9 13l3 3 3-3")}</>,
  "sev-informational": <>{R(3.5, 3.5, 17, 17, 3)}{P("M12 11v5M12 8h.01")}</>,
  "sev-unknown": <><circle cx={12} cy={12} r={8.5} strokeDasharray="3 2.6" />{P("M9.8 9.6a2.3 2.3 0 114 1.6c-.9.7-1.8 1.1-1.8 2.3M12 16.6h.01")}</>,
  "state-resolved": <>{C(12, 12, 9)}{P("M8 12.3l2.8 2.8L16 9.6")}</>,
  "state-confirmed": <>{P("M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z")}{P("M9 12l2.2 2.2L15 10.4")}</>,
  "state-question": <>{C(12, 12, 9)}{P("M9.8 9.6a2.3 2.3 0 114 1.6c-.9.7-1.8 1.1-1.8 2.3M12 16.6h.01")}</>,
  "state-dot": <>{C(12, 12, 9)}{C(12, 12, 3)}</>,
  "state-no": <>{C(12, 12, 9)}{P("M6 6l12 12")}</>,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof ICONS;

export function Icon({ name, size = 16, ...rest }: { name: IconName; size?: number } & Omit<SVGProps<SVGSVGElement>, "name">) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" {...rest}>
      {ICONS[name]}
    </svg>
  );
}

export const KIND_ICON: Record<EntityKind, IconName> = {
  asset: "server", service: "plug", technology: "layers", endpoint: "link",
  observation: "eye", finding: "alert", evidence: "file", remediation: "wrench",
};

export const SEVERITY_ICON: Record<Severity, IconName> = {
  critical: "sev-critical", high: "sev-high", medium: "sev-medium", low: "sev-low",
  informational: "sev-informational", unknown: "sev-unknown",
};
