// Settings and system health, set from the browser so no shell or .env editing is needed.

import { useEffect, useState } from "react";
import { api, type HealthCheck, type SettingsField } from "../api.ts";
import { useApp } from "../app-store.ts";
import { Icon } from "../icons.tsx";
import { Button, Chip, cx, Dialog, ErrorBanner, Field, Loading, toast, useSubmit } from "../ui.tsx";

const STATUS_TONE: Record<HealthCheck["status"], string> = { ok: "resolved", warn: "warn", error: "danger" };

function HealthList() {
  const health = useApp((s) => s.health);
  if (!health) return null;
  return (
    <section className="kit-stack-sm">
      <h4>System checks</h4>
      {health.checks.map((c) => (
        <div key={c.id} className="kit-row" style={{ alignItems: "flex-start" }}>
          <Chip tone={STATUS_TONE[c.status]}>{c.status === "ok" ? "OK" : c.status === "warn" ? "Limited" : "Missing"}</Chip>
          <span className="kit-grow">
            <strong>{c.label}</strong>
            <span className="kit-small kit-muted" style={{ display: "block" }}>{c.detail}{c.feature && c.status !== "ok" ? ` — affects: ${c.feature}` : ""}</span>
          </span>
        </div>
      ))}
    </section>
  );
}

export function SettingsDialog({ onClose }: { onClose: () => void }) {
  const canEdit = useApp((s) => s.permissions.includes("engagement.create"));
  const [fields, setFields] = useState<SettingsField[] | null>(null);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [loadError, setLoadError] = useState<unknown>(null);
  const [test, setTest] = useState<{ ok: boolean; detail: string } | null>(null);
  const submit = useSubmit();
  const testing = useSubmit();

  useEffect(() => {
    void useApp.getState().refreshHealth();
    if (!canEdit) { setFields([]); return; }
    api.settings().then((d) => setFields(d.fields), setLoadError);
  }, [canEdit]);

  const set = (key: string, value: string) => setEdits((e) => ({ ...e, [key]: value }));
  const save = () => submit.run(async () => {
    const result = await api.saveSettings(edits);
    setFields(result.fields);
    setEdits({});
    // Refresh health and capabilities: configuring AI here should enable chat without a reload.
    await Promise.all([useApp.getState().refreshHealth(), useApp.getState().refreshCapabilities()]);
    toast.ok("Settings saved");
  });
  const runTest = () => testing.run(async () => { setTest(await api.testLlm()); });

  const dirty = Object.keys(edits).length > 0;
  return (
    <Dialog title="Settings and health" width={640} onClose={onClose} busy={submit.busy}
      footer={<>
        <Button onClick={onClose} disabled={submit.busy}>Close</Button>
        {canEdit ? <Button variant="primary" busy={submit.busy} disabled={!dirty} onClick={save}>Save changes</Button> : null}
      </>}>
      <div className="kit-stack">
        <HealthList />
        {loadError ? <ErrorBanner error={loadError} /> : null}
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        {!canEdit ? <p className="kit-muted">Your role can see system health. Ask an administrator to change the AI endpoint and keys.</p> : null}
        {canEdit && !fields ? <Loading label="Loading settings…" /> : null}
        {canEdit && fields ? (
          <section className="kit-stack-sm">
            <h4>Configuration</h4>
            <p className="kit-small kit-muted">Keys are stored only on this machine and are never shown back here. A scan still runs with no AI key — only the written summaries and chat need one.</p>
            {fields.map((f) => (
              <Field key={f.key} label={f.label} hint={f.feature}
                error={null} optional={f.key !== "LLM_URL" && f.key !== "LLM_KEY"}>
                {(p) => f.source === "environment" ? (
                  <input {...p} className="kit-input" value={f.value ?? "(set by environment)"} disabled />
                ) : f.secret ? (
                  <div className="kit-row">
                    <input {...p} className="kit-input kit-grow" type="password" autoComplete="new-password"
                      placeholder={f.configured ? "•••••••• (leave blank to keep)" : "Not set"}
                      value={edits[f.key] ?? ""} onChange={(e) => set(f.key, e.target.value)} />
                    {f.configured ? <Button small onClick={() => set(f.key, "")} title="Clear this key">Clear</Button> : null}
                  </div>
                ) : (
                  <input {...p} className="kit-input" placeholder={f.placeholder}
                    value={edits[f.key] ?? f.value ?? ""} onChange={(e) => set(f.key, e.target.value)} />
                )}
              </Field>
            ))}
            <div className="kit-row">
              <Button small icon="plug" busy={testing.busy} onClick={runTest}>Test AI connection</Button>
              {test ? <span className={cx("kit-small", test.ok ? "kit-ok" : "kit-danger")}><Icon name={test.ok ? "check" : "alert"} size={13} /> {test.detail}</span> : null}
            </div>
          </section>
        ) : null}
      </div>
    </Dialog>
  );
}

export function HealthPill({ onOpen }: { onOpen: () => void }) {
  const health = useApp((s) => s.health);
  if (!health) return null;
  const errors = health.checks.filter((c) => c.status === "error").length;
  const warns = health.checks.filter((c) => c.status === "warn").length;
  if (!errors && !warns) return null;
  return (
    <button type="button" className={cx("ws-health", errors ? "is-error" : "is-warn")} onClick={onOpen}
      title="Open settings and health">
      <Icon name={errors ? "alert" : "shield"} size={14} />
      {errors ? `${errors} blocking` : `${warns} limited`}
    </button>
  );
}
