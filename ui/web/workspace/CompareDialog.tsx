// Compare two finished scan runs: what opened or closed, versions, advisories and modules.

import { useMemo, useState } from "react";
import { api, type RunDiff } from "../api.ts";
import { useApp } from "../app-store.ts";
import { Button, Dialog, ErrorBanner, Field, Loading, useSubmit } from "../ui.tsx";

function line(item: Record<string, unknown>): string {
  const host = item.host as string | undefined;
  const port = item.port as number | undefined;
  const proto = (item.protocol as string) ?? "tcp";
  const where = host && port !== undefined ? `${host}:${port}/${proto}` : host ?? "";
  const bits = [where];
  if (item.service) bits.push(String(item.service));
  if (item.id) bits.push(String(item.id));
  if (item.module) bits.push(String(item.module));
  if (item.path) bits.push(String(item.path));
  if (item.from || item.to) bits.push(`${item.from ?? "?"} → ${item.to ?? "?"}`);
  return bits.filter(Boolean).join(" · ");
}

const SECTIONS: Array<[keyof RunDiff, string]> = [
  ["ports_opened", "Ports opened"],
  ["ports_closed", "Ports closed"],
  ["versions_changed", "Versions changed"],
  ["advisories_appeared", "Advisories appeared"],
  ["advisories_disappeared", "Advisories gone"],
  ["modules_confirmed", "Modules now version-confirmed"],
  ["modules_unconfirmed", "Modules no longer matching"],
];

export function CompareDialog({ onClose }: { onClose: () => void }) {
  const runs = useApp((s) => s.scanRuns).filter((r) => r.status === "completed" || r.status === "failed");
  const [left, setLeft] = useState(() => runs[1]?.id ?? runs[0]?.id ?? "");
  const [right, setRight] = useState(() => runs[0]?.id ?? "");
  const [diff, setDiff] = useState<RunDiff | null>(null);
  const submit = useSubmit();
  const label = (id: string) => { const r = runs.find((x) => x.id === id); return r ? `${r.start ?? r.id} — ${r.targets.join(", ")}` : id; };

  const run = () => submit.run(async () => { setDiff(await api.compareRuns(left, right)); });
  const changed = useMemo(() => diff ? SECTIONS.some(([k]) => (diff[k] as unknown[]).length) : false, [diff]);

  return (
    <Dialog title="Compare scan runs" width={680} onClose={onClose} busy={submit.busy}
      footer={<><Button onClick={onClose}>Close</Button><Button variant="primary" disabled={!left || !right || left === right} busy={submit.busy} onClick={run}>Compare</Button></>}>
      <div className="kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        {runs.length < 2 ? <p className="kit-muted">At least two finished runs are needed to compare.</p> : (
          <div className="kit-row">
            <div className="kit-grow"><Field label="Earlier run">{(p) => <select {...p} className="kit-select" value={left} onChange={(e) => setLeft(e.target.value)}>{runs.map((r) => <option key={r.id} value={r.id}>{label(r.id)}</option>)}</select>}</Field></div>
            <div className="kit-grow"><Field label="Later run">{(p) => <select {...p} className="kit-select" value={right} onChange={(e) => setRight(e.target.value)}>{runs.map((r) => <option key={r.id} value={r.id}>{label(r.id)}</option>)}</select>}</Field></div>
          </div>
        )}
        {submit.busy ? <Loading label="Comparing…" /> : null}
        {diff && !changed ? <p className="kit-muted">No differences in ports, versions, advisories or modules between these runs.</p> : null}
        {diff && changed ? SECTIONS.filter(([k]) => (diff[k] as unknown[]).length).map(([k, title]) => (
          <section key={String(k)} className="kit-stack-sm">
            <h4>{title} ({(diff[k] as unknown[]).length})</h4>
            <ul className="kit-small" style={{ margin: 0, paddingLeft: 18 }}>
              {(diff[k] as Array<Record<string, unknown>>).map((item, i) => <li key={i} className="kit-mono kit-break">{line(item)}</li>)}
            </ul>
          </section>
        )) : null}
      </div>
    </Dialog>
  );
}
