// The "New scan" front door: paste targets, pick depth, start one scan into a fresh engagement.

import { useMemo, useRef, useState } from "react";
import { api, ApiFailure } from "../api.ts";
import { useApp } from "../app-store.ts";
import { Icon } from "../icons.tsx";
import { Button, Chip, cx, Dialog, ErrorBanner, Field, toast, useSubmit } from "../ui.tsx";

const PRESETS = [
  { id: "quick", label: "Quick", ports: 100, hint: "100 common ports — fastest" },
  { id: "standard", label: "Standard", ports: 500, hint: "500 ports — a good default" },
  { id: "deep", label: "Deep", ports: 2000, hint: "2000 ports — slower, more thorough" },
] as const;

type Rejected = { line: number; input: string; reason: string };

/** A light client-side count; the server is authoritative and returns precise line errors. */
function countTargets(text: string): number {
  return text.split("\n").map((l) => l.split("#")[0].trim()).filter(Boolean).length;
}

export function NewScanDialog({ onClose, onStarted }: { onClose: () => void; onStarted: (engagementId: string) => void }) {
  const canScan = useApp((s) => s.permissions.includes("import.run"));
  const [targets, setTargets] = useState("");
  const [preset, setPreset] = useState<string>("standard");
  const [customPorts, setCustomPorts] = useState("500");
  const [name, setName] = useState("");
  const [udp, setUdp] = useState(false);
  const [ipv6, setIpv6] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const [rejected, setRejected] = useState<Rejected[]>([]);
  const fileRef = useRef<HTMLInputElement>(null);
  const submit = useSubmit();

  const ports = preset === "custom" ? Number(customPorts) : PRESETS.find((p) => p.id === preset)!.ports;
  const count = useMemo(() => countTargets(targets), [targets]);
  const portsOk = Number.isInteger(ports) && ports >= 1 && ports <= 8367;

  const loadFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => setTargets(String(reader.result ?? ""));
    reader.readAsText(file);
  };

  const start = () => {
    setRejected([]);
    void submit.run(async () => {
      try {
        const result = await api.createAndScan({ name: name.trim() || undefined, targetsText: targets, topPorts: ports, udp, ipv6 });
        toast.ok(`Scanning ${result.scan.targets.length} target${result.scan.targets.length === 1 ? "" : "s"}`);
        onStarted(result.engagementId);
      } catch (err) {
        if (err instanceof ApiFailure && Array.isArray((err.details as { rejected?: Rejected[] })?.rejected)) {
          setRejected((err.details as { rejected: Rejected[] }).rejected);
        }
        throw err;
      }
    });
  };

  return (
    <Dialog title="New scan" width={640} onClose={onClose} busy={submit.busy}
      subtitle="Paste the IP addresses or CIDR ranges you are authorized to scan. A new engagement is created for the results."
      footer={<>
        <Button onClick={onClose} disabled={submit.busy}>Cancel</Button>
        <Button variant="primary" icon="crosshair" busy={submit.busy}
          disabledReason={!canScan ? "Your role is not permitted to start scans."
            : count === 0 ? "Add at least one target."
            : !portsOk ? "Choose a valid number of ports."
            : !authorized ? "Confirm you are authorized to scan these targets." : null}
          onClick={start}>Start scan</Button>
      </>}>
      <form className="kit-stack" onSubmit={(e) => { e.preventDefault(); if (authorized && count && portsOk) start(); }} noValidate>
        {submit.error && rejected.length === 0 ? <ErrorBanner error={submit.error} /> : null}
        <Field label="Targets" hint="One IP or CIDR per line. Lines starting with # are ignored.">
          {(p) => <textarea {...p} className="kit-textarea kit-mono" rows={6} value={targets} autoFocus
            placeholder={"10.10.10.0/24\n192.0.2.5\n# comments allowed"} onChange={(e) => setTargets(e.target.value)} />}
        </Field>
        <div className="kit-row">
          <Chip tone={count ? "accent" : undefined} icon="cursor">{count} target{count === 1 ? "" : "s"}</Chip>
          <Button small icon="upload" onClick={() => fileRef.current?.click()}>Load from file…</Button>
          <input ref={fileRef} type="file" accept=".txt,.csv,.list,text/plain" style={{ display: "none" }}
            onChange={(e) => { const f = e.target.files?.[0]; if (f) loadFile(f); e.target.value = ""; }} />
        </div>
        {rejected.length ? (
          <div className="kit-banner kit-banner--error">
            <Icon name="alert" />
            <div className="kit-grow">
              <strong>Fix these lines:</strong>
              <ul className="kit-small" style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                {rejected.map((r) => <li key={r.line}>Line {r.line} (<span className="kit-mono">{r.input}</span>): {r.reason}</li>)}
              </ul>
            </div>
          </div>
        ) : null}
        <fieldset className="kit-fieldset">
          <legend>Scan depth</legend>
          <div className="kit-row-wrap">
            {PRESETS.map((pr) => (
              <label key={pr.id} className={cx("ns-preset", preset === pr.id && "is-on")}>
                <input type="radio" name="preset" checked={preset === pr.id} onChange={() => setPreset(pr.id)} />
                <span><strong>{pr.label}</strong><span className="kit-small kit-muted" style={{ display: "block" }}>{pr.hint}</span></span>
              </label>
            ))}
            <label className={cx("ns-preset", preset === "custom" && "is-on")}>
              <input type="radio" name="preset" checked={preset === "custom"} onChange={() => setPreset("custom")} />
              <span><strong>Custom</strong>
                <input className="kit-input kit-small" style={{ width: 90, marginTop: 4 }} type="number" min={1} max={8367}
                  value={customPorts} onFocus={() => setPreset("custom")} onChange={(e) => setCustomPorts(e.target.value)} /></span>
            </label>
          </div>
        </fieldset>
        <button type="button" className="ns-adv" onClick={() => setAdvanced((v) => !v)}>
          <Icon name={advanced ? "minus" : "plus"} size={13} /> Advanced options
        </button>
        {advanced ? (
          <div className="kit-stack-sm">
            <Field label="Engagement name" optional hint="Defaults to the date and time.">
              {(p) => <input {...p} className="kit-input" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} />}
            </Field>
            <label className="kit-check"><input type="checkbox" checked={udp} onChange={(e) => setUdp(e.target.checked)} />Also scan UDP (slower)</label>
            <label className="kit-check"><input type="checkbox" checked={ipv6} onChange={(e) => setIpv6(e.target.checked)} />Allow IPv6 targets</label>
          </div>
        ) : null}
        <label className="kit-check"><input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          <span>I am authorized to scan {count === 1 ? "this target" : "these targets"}.</span></label>
      </form>
    </Dialog>
  );
}
