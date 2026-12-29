// Engagement-level dialogs: create engagement, add targets, import results, export, activity.

import { useEffect, useMemo, useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { GraphSnapshot, ImportJob } from "../../shared/contracts.ts";
import { matchScope, parseIdentifier, parseScopeEntry, splitIdentifiers } from "../../shared/identifiers.ts";
import { api, download, saveBlob, type AssetResult, type DiscoveryJob, type ModuleRunJob, type ScanJob } from "../api.ts";
import { useApp } from "../app-store.ts";
import { formatBytes, formatDateTime, formatRelative, plural, shortHash, titleCase, toDateInput } from "../format.ts";
import { Icon, KIND_ICON } from "../icons.tsx";
import { GraphSnapshotSvg } from "../report/graph-svg.tsx";
import { Button, Chip, cx, Dialog, ErrorBanner, Field, Loading, toast, useSubmit } from "../ui.tsx";
import { afterWrite, nodeById, useEngage } from "./engage-store.ts";
import { presentNode } from "./entity-presenters.ts";
import { useGraphDerived } from "./GraphCanvas.tsx";
import { canvasNodes } from "./graph-model.ts";
import { useGraphView } from "./graph-view-store.ts";

const close = () => useEngage.getState().openDialog(null);

// ---------------------------------------------------------------- new engagement

export function NewEngagementDialog({ onCreated, onClose }: { onCreated: (id: string) => void; onClose: () => void }) {
  const users = useApp((s) => s.users);
  const me = useApp((s) => s.user);
  const today = new Date();
  const [form, setForm] = useState({
    name: "", purpose: "", ownerId: me?.id ?? "", scope: "",
    windowStart: toDateInput(today.toISOString()), windowEnd: toDateInput(new Date(today.getTime() + 14 * 86_400_000).toISOString()),
  });
  const [local, setLocal] = useState<Record<string, string>>({});
  const submit = useSubmit();
  const set = (patch: Partial<typeof form>) => setForm((f) => ({ ...f, ...patch }));
  const errors = { ...submit.fields, ...local };

  const validate = () => {
    const out: Record<string, string> = {};
    if (form.name.trim().length < 3) out.name = "Enter an engagement name of at least 3 characters.";
    if (form.purpose.trim().length < 10) out.purpose = "Describe the purpose and authorization of the assessment (at least 10 characters).";
    if (!form.ownerId) out.ownerId = "Select an engagement owner.";
    const entries = splitIdentifiers(form.scope);
    if (entries.length > 0) {
      const bad = entries.map(parseScopeEntry).filter((r) => !r.ok).map((r) => (r as { reason: string }).reason);
      if (bad.length) out.scope = bad.join(" ");
    }
    if (!form.windowStart) out.windowStart = "Enter the start of the assessment window.";
    if (!form.windowEnd) out.windowEnd = "Enter the end of the assessment window.";
    if (form.windowStart && form.windowEnd && form.windowEnd <= form.windowStart) out.windowEnd = "The window must end after it starts.";
    return out;
  };

  const create = () => {
    const found = validate();
    setLocal(found);
    if (Object.keys(found).length) return;
    void submit.run(async () => {
      const engagement = await api.createEngagement({
        name: form.name, purpose: form.purpose, ownerId: form.ownerId, scope: splitIdentifiers(form.scope),
        windowStart: new Date(`${form.windowStart}T00:00:00`).toISOString(), windowEnd: new Date(`${form.windowEnd}T23:59:59`).toISOString(),
      });
      await useApp.getState().refreshEngagements();
      toast.ok(`Created engagement “${engagement.name}”`);
      onCreated(engagement.id);
    });
  };

  return (
    <Dialog title="New blank engagement" subtitle="Start with no targets on the graph. Permitted assets are optional and grow when you add or discover targets." onClose={onClose} busy={submit.busy}
      footer={<><Button onClick={onClose} disabled={submit.busy}>Cancel</Button><Button variant="primary" busy={submit.busy} onClick={create}>Create engagement</Button></>}>
      <form className="kit-stack" onSubmit={(e) => { e.preventDefault(); create(); }} noValidate>
        {submit.error && Object.keys(submit.fields).length === 0 ? <ErrorBanner error={submit.error} /> : null}
        <Field label="Name" error={errors.name}>{(p) => <input {...p} className="kit-input" value={form.name} maxLength={120} onChange={(e) => set({ name: e.target.value })} autoFocus />}</Field>
        <Field label="Purpose and authorization" error={errors.purpose} hint="Why the assessment is being done and who authorized it.">
          {(p) => <textarea {...p} className="kit-textarea" value={form.purpose} maxLength={2000} onChange={(e) => set({ purpose: e.target.value })} />}
        </Field>
        <Field label="Owner" error={errors.ownerId}>
          {(p) => (
            <select {...p} className="kit-select" value={form.ownerId} onChange={(e) => set({ ownerId: e.target.value })}>
              <option value="">Select…</option>
              {users.map((u) => <option key={u.id} value={u.id}>{u.name} ({titleCase(u.role)})</option>)}
            </select>
          )}
        </Field>
        <Field label="Permitted assets (optional)" error={errors.scope} hint="Leave blank to start empty. You can also add targets later; each one is recorded here automatically.">
          {(p) => <textarea {...p} className="kit-textarea kit-mono" value={form.scope} onChange={(e) => set({ scope: e.target.value })} placeholder={"192.0.2.0/24\n*.example.test"} />}
        </Field>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Assessment window starts" error={errors.windowStart}>{(p) => <input {...p} type="date" className="kit-input" value={form.windowStart} onChange={(e) => set({ windowStart: e.target.value })} />}</Field></div>
          <div className="kit-grow"><Field label="Assessment window ends" error={errors.windowEnd}>{(p) => <input {...p} type="date" className="kit-input" value={form.windowEnd} onChange={(e) => set({ windowEnd: e.target.value })} />}</Field></div>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- adopt a scan run

/**
 * Creates an engagement from a finished scan run and imports the run into it.
 *
 * The scope comes from the run's recorded targets, so the engagement can only ever contain what
 * the scan was authorized to touch.
 */
export function AdoptRunDialog({ onCreated, onClose }: { onCreated: (id: string) => void; onClose: () => void }) {
  const runs = useApp((s) => s.scanRuns);
  const users = useApp((s) => s.users);
  const me = useApp((s) => s.user);
  const finished = runs.filter((r) => r.status === "completed" || r.status === "failed");
  const [runId, setRunId] = useState(() => finished[0]?.id ?? "");
  const [ownerId, setOwnerId] = useState(me?.id ?? "");
  const [purpose, setPurpose] = useState("");
  const submit = useSubmit();
  const run = finished.find((r) => r.id === runId) ?? null;

  useEffect(() => { if (run && !purpose) setPurpose(`Import of scan run ${run.id}. Authorized by the operator who started the scan.`); }, [run, purpose]);

  const create = () => submit.run(async () => {
    if (!run) return;
    const engagement = await api.createEngagement({
      name: `Scan ${run.id} — ${run.targets.join(", ")}`.slice(0, 120),
      purpose, ownerId,
      scope: run.targets,
      windowStart: run.start ?? new Date().toISOString(),
      windowEnd: run.finish ?? run.start ?? new Date().toISOString(),
    });
    await useApp.getState().refreshEngagements();
    // The import runs in the background; the engagement opens with its records already arriving.
    await api.createImport(engagement.id, { runId: run.id });
    toast.ok(`Created “${engagement.name}” and started importing the run`);
    onCreated(engagement.id);
  });

  return (
    <Dialog title="Engagement from a scan run" width={680} onClose={onClose} busy={submit.busy}
      subtitle="Permitted assets are initialized from the run's recorded targets. You can add other targets on the graph afterward."
      footer={<><Button onClick={onClose} disabled={submit.busy}>Cancel</Button><Button variant="primary" busy={submit.busy} disabled={!run || purpose.trim().length < 10} onClick={create}>Create and import</Button></>}>
      <form className="kit-stack" onSubmit={(e) => { e.preventDefault(); create(); }} noValidate>
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        {finished.length === 0 ? <p className="kit-muted">No finished scan run has been written yet. Run a scan, then come back.</p> : null}
        <fieldset className="kit-fieldset">
          <legend>Scan run</legend>
          <div className="eg-choices">
            {finished.map((r) => (
              <label key={r.id} className={cx("eg-choice", runId === r.id && "is-selected")}>
                <input type="radio" name="adopt-run" checked={runId === r.id} onChange={() => setRunId(r.id)} />
                <span className="kit-grow">
                  <strong className="kit-mono">{r.id}</strong>
                  <span className="kit-small kit-secondary" style={{ display: "block" }}>{r.targets.join(", ") || "no target recorded"}</span>
                  <span className="kit-small kit-muted">{r.status} · {r.advisoryCount} advisories · {formatDateTime(r.finish ?? r.start)}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
        <Field label="Owner">
          {(p) => (
            <select {...p} className="kit-select" value={ownerId} onChange={(e) => setOwnerId(e.target.value)}>
              {users.map((u) => <option key={u.id} value={u.id}>{u.name} ({titleCase(u.role)})</option>)}
            </select>
          )}
        </Field>
        <Field label="Purpose and authorization" hint="Why this run was authorized. At least 10 characters.">
          {(p) => <textarea {...p} className="kit-textarea" value={purpose} maxLength={2000} onChange={(e) => setPurpose(e.target.value)} />}
        </Field>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- add target

export function AddTargetDialog() {
  const engagement = useEngage((s) => s.engagement)!;
  const [text, setText] = useState("");
  const [results, setResults] = useState<AssetResult[] | null>(null);
  const submit = useSubmit();
  const candidates = useMemo(() => splitIdentifiers(text).map((input) => {
    const parsed = parseIdentifier(input);
    if (!parsed.ok) return { input, ok: false, note: parsed.reason };
    const entry = matchScope(parsed.canonical, engagement.scope);
    const scopeNote = entry ? `in scope (${entry})` : "will be recorded in permitted assets when added";
    return { input, ok: true, note: `${parsed.type.toUpperCase()} · ${scopeNote}` };
  }), [text, engagement.scope]);
  const valid = candidates.filter((c) => c.ok);

  const add = () => submit.run(async () => {
    const res = await api.addAssets(engagement.id, valid.map((c) => c.input));
    setResults(res.results);
    await afterWrite();
    const created = res.results.filter((r) => r.status === "created");
    const ids = res.results.map((r) => r.nodeId).filter((id): id is string => !!id);
    if (ids.length) setTimeout(() => useEngage.getState().select(ids.slice(0, 1), { focus: true }), 400);
    if (created.length && res.results.every((r) => r.status === "created")) { toast.ok(`Added ${plural(created.length, "target")}`); close(); }
  });

  return (
    <Dialog title="Add target" subtitle="Targets become graph roots. Recorded permitted assets are for reference only." onClose={close} busy={submit.busy}
      footer={results
        ? <Button variant="primary" onClick={close}>Done</Button>
        : <><Button onClick={close}>Cancel</Button><Button variant="primary" busy={submit.busy} disabled={valid.length === 0} onClick={add}>Add {valid.length ? plural(valid.length, "target") : "target"}</Button></>}>
      <div className="kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        {results ? (
          <ul className="eg-checklist" aria-label="Result">
            {results.map((r) => (
              <li key={r.input} className={cx(r.status === "rejected" && "is-bad")}>
                <Icon name={r.status === "created" ? "check" : r.status === "duplicate" ? "info" : "alert"} />
                <span className="kit-grow"><span className="kit-mono">{r.identifier ?? r.input}</span> — {r.status === "created" ? "added as a new root" : r.reason}</span>
              </li>
            ))}
          </ul>
        ) : (
          <>
            <Field label="IP addresses or hostnames" hint="One per line, or separated by commas or spaces. Adding a target only records it; nothing is sent to the asset.">
              {(p) => <textarea {...p} className="kit-textarea kit-mono" value={text} autoFocus onChange={(e) => setText(e.target.value)} placeholder={"192.0.2.30\napp.example.test"} />}
            </Field>
            {candidates.length ? (
              <ul className="eg-checklist" aria-live="polite">
                {candidates.map((c, i) => (
                  <li key={`${c.input}-${i}`} className={cx(!c.ok && "is-bad")}><Icon name={c.ok ? "check" : "alert"} /><span className="kit-grow"><span className="kit-mono">{c.input}</span> — {c.note}</span></li>
                ))}
              </ul>
            ) : null}
          </>
        )}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- import

const ACTIVE: ImportJob["status"][] = ["pending", "processing", "committing"];

export function importStatusChip(job: ImportJob) {
  switch (job.status) {
    case "complete": return <Chip tone="resolved" icon="check">{job.committedRevision ? "Committed" : "No changes"}</Chip>;
    case "failed": return <Chip tone="danger" icon="alert">Failed</Chip>;
    case "canceled": return <Chip icon="state-no">Canceled</Chip>;
    case "awaiting-review": return <Chip tone="warn" icon="eye">Needs review</Chip>;
    case "pending": return <Chip icon="clock">Pending</Chip>;
    default: return <Chip tone="accent" icon="refresh">Processing</Chip>;
  }
}

function ImportReview({ job, resolutions, setResolutions }: { job: ImportJob; resolutions: Record<string, "keep" | "incoming">; setResolutions: (r: Record<string, "keep" | "incoming">) => void }) {
  const groups = (["add", "update", "conflict", "unchanged"] as const).map((action) => ({ action, items: job.plan.filter((p) => p.action === action) }));
  const label = { add: "New", update: "Updated", conflict: "Kept in conflict", unchanged: "Unchanged" };
  const done = job.status === "complete";
  return (
    <div className="kit-stack">
      <div className="kit-row-wrap">
        <Chip tone="accent">{job.importerName}</Chip>
        {job.format ? <Chip>{job.format.tool ?? job.format.name}{job.format.toolVersion ? ` ${job.format.toolVersion}` : ""}{job.format.version ? ` · format ${job.format.version}` : ""}</Chip> : null}
        <Chip>{formatBytes(job.byteSize)}</Chip>
        {job.artifactHash ? <Chip title={job.artifactHash}>SHA-256 {shortHash(job.artifactHash, 10)}</Chip> : null}
        {job.partial ? <Chip tone="warn" icon="alert">Partial</Chip> : null}
      </div>
      {job.duplicateOf ? (
        <div className="kit-banner kit-banner--info"><Icon name="info" /><span>This exact artifact was imported before. Repeating it does not create duplicates; anything listed as new below was added since.</span></div>
      ) : null}
      <div className="eg-import-counts" role="group" aria-label="Change set summary">
        {groups.map((g) => (<div key={g.action} className="eg-import-count"><span className="eg-import-count__n">{job.counts[g.action]}</span><span className="kit-small kit-secondary">{label[g.action]}</span></div>))}
      </div>
      {job.conflicts.length ? (
        <section className="kit-stack-sm">
          <h4>Conflicting values ({job.conflicts.length})</h4>
          <p className="kit-small kit-secondary">The artifact disagrees with the current summary. Choose which value the summary should carry. Either way, the incoming value is preserved as a source observation.</p>
          {job.conflicts.map((c) => (
            <fieldset key={c.id} className="eg-conflict kit-fieldset" disabled={done}>
              <legend>{c.label} — {c.field}</legend>
              <label className="kit-check"><input type="radio" name={c.id} checked={(resolutions[c.id] ?? "keep") === "keep"} onChange={() => setResolutions({ ...resolutions, [c.id]: "keep" })} />Keep current: <span className="kit-mono">{c.current}</span></label>
              <label className="kit-check"><input type="radio" name={c.id} checked={resolutions[c.id] === "incoming"} onChange={() => setResolutions({ ...resolutions, [c.id]: "incoming" })} />Use incoming: <span className="kit-mono">{c.incoming}</span></label>
            </fieldset>
          ))}
        </section>
      ) : null}
      {job.warnings.length ? (
        <section><h4>Parse warnings ({job.warnings.length})</h4><ul className="eg-plain">{job.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></section>
      ) : null}
      {job.unsupported.length ? (
        <section><h4>Unsupported or skipped records ({job.unsupported.length})</h4><ul className="eg-plain">{job.unsupported.map((u, i) => <li key={i}><span className="kit-mono">{u.record}</span> — {u.reason}</li>)}</ul></section>
      ) : null}
      <section>
        <h4>Change set</h4>
        {groups.filter((g) => g.items.length && g.action !== "unchanged").map((g) => (
          <ul key={g.action} className="eg-plan" aria-label={label[g.action]}>
            {g.items.map((item) => (
              <li key={item.key}><Icon name={KIND_ICON[item.entityKind]} size={14} /><span className="kit-grow kit-break">{item.label}{item.detail ? <span className="kit-muted"> — {item.detail}</span> : null}</span><Chip tone={g.action === "add" ? "accent" : g.action === "conflict" ? "warn" : undefined}>{label[g.action]}</Chip></li>
            ))}
          </ul>
        ))}
        {job.counts.add + job.counts.update + job.counts.conflict === 0 ? <p className="kit-secondary">Nothing new: every record already matches the engagement. Entity and finding totals stay the same.</p> : null}
        {job.counts.unchanged ? <p className="kit-small kit-muted">{plural(job.counts.unchanged, "record")} already match and are left unchanged.</p> : null}
      </section>
      <details>
        <summary className="kit-small">Importer limitations</summary>
        <ul className="eg-plain">{job.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
      </details>
    </div>
  );
}

export function ImportDialog({ nodeId, jobId: initialJobId }: { nodeId?: string; jobId?: string }) {
  const engagementId = useEngage((s) => s.engagementId)!;
  const graph = useEngage((s) => s.graph);
  const imports = useEngage((s) => s.imports);
  const runs = useApp((s) => s.scanRuns);
  const importers = useApp((s) => s.importers);
  const maxBytes = useApp((s) => s.capabilities?.maxArtifactBytes ?? 2 * 1024 * 1024);
  const target = nodeById(graph, nodeId);
  const [source, setSource] = useState<"run" | "file">(runs.length ? "run" : "file");
  const [runId, setRunId] = useState(() => runs.find((r) => r.status === "completed")?.id ?? runs[0]?.id ?? "");
  const [file, setFile] = useState<{ name: string; content: string; size: number } | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [importerId, setImporterId] = useState("");
  const [jobId, setJobId] = useState<string | null>(initialJobId ?? null);
  const [resolutions, setResolutions] = useState<Record<string, "keep" | "incoming">>({});
  const submit = useSubmit();
  const job = imports.find((i) => i.id === jobId) ?? null;
  const active = !!job && ACTIVE.includes(job.status);

  // Events normally drive progress; polling covers an interrupted event stream.
  useEffect(() => {
    if (!jobId || (job && !ACTIVE.includes(job.status))) return;
    const t = setInterval(() => { void useEngage.getState().refreshLists(); }, 1500);
    return () => clearInterval(t);
  }, [jobId, job]);
  useEffect(() => { if (job?.status === "complete" && job.committedRevision) void afterWrite(); }, [job?.status, job?.committedRevision]);

  const pick = async (f: File | undefined) => {
    setFileError(null);
    setFile(null);
    if (!f) return;
    if (f.size > maxBytes) { setFileError(`The file is ${formatBytes(f.size)}; artifacts are limited to ${formatBytes(maxBytes)}.`); return; }
    setFile({ name: f.name, content: await f.text(), size: f.size });
  };

  const start = () => submit.run(async () => {
    const created = source === "run"
      ? await api.createImport(engagementId, { runId })
      : await api.createImport(engagementId, { filename: file!.name, content: file!.content, importerId: importerId || null });
    useEngage.getState().upsertImport(created);
    setResolutions({});
    setJobId(created.id);
  });
  const commit = () => submit.run(async () => { useEngage.getState().upsertImport(await api.commitImport(engagementId, job!.id, resolutions)); });
  const cancel = () => submit.run(async () => { useEngage.getState().upsertImport(await api.cancelImport(engagementId, job!.id)); });
  const again = () => { setJobId(null); submit.clear(); };

  const chosenImporter = importers.find((i) => i.id === importerId);
  const runnable = source === "run" ? !!runId : !!file;

  let footer;
  if (!job) footer = <><Button onClick={close}>Close</Button><Button variant="primary" icon="upload" busy={submit.busy} disabled={!runnable} onClick={start}>Start import</Button></>;
  else if (job.status === "awaiting-review") footer = <><Button onClick={cancel} busy={submit.busy}>Cancel import</Button><Button variant="primary" busy={submit.busy} onClick={commit}>{job.counts.add + job.counts.update + job.counts.conflict > 0 ? "Commit change set" : "Finish (no changes)"}</Button></>;
  else if (active) footer = <>{job.status !== "committing" ? <Button onClick={cancel} busy={submit.busy}>Cancel import</Button> : null}<Button onClick={close}>Continue in background</Button></>;
  else footer = <><Button onClick={again}>Import another</Button><Button variant="primary" onClick={close}>Done</Button></>;

  return (
    <Dialog title="Import results" width={680} onClose={close}
      subtitle={target ? `For target ${target.label}. Records for other in-scope assets in the artifact are imported too.` : "Import an operator-produced result artifact or a synthetic fixture. Importers only parse; nothing is executed."}
      footer={footer}>
      <div className="kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        {!job ? (
          <>
            <div className="ws-seg" role="radiogroup" aria-label="Artifact source">
              {runs.length ? <button type="button" role="radio" aria-checked={source === "run"} className="ws-seg__btn" onClick={() => setSource("run")}>Scan run</button> : null}
              <button type="button" role="radio" aria-checked={source === "file"} className="ws-seg__btn" onClick={() => setSource("file")}>Upload file</button>
            </div>
            {source === "run" ? (
              <fieldset className="kit-fieldset">
                <legend>Completed scan run</legend>
                <div className="eg-choices">
                  {runs.map((r) => (
                    <label key={r.id} className={cx("eg-choice", runId === r.id && "is-selected")}>
                      <input type="radio" name="run" checked={runId === r.id} onChange={() => setRunId(r.id)} />
                      <span className="kit-grow">
                        <strong className="kit-mono">{r.id}</strong>
                        <span className="kit-small kit-secondary" style={{ display: "block" }}>{r.targets.join(", ") || "no target recorded"}</span>
                        <span className="kit-small kit-muted">{r.status} · {r.advisoryCount} advisories · {formatDateTime(r.finish ?? r.start)}</span>
                      </span>
                    </label>
                  ))}
                </div>
                <p className="kit-small kit-muted">Services, observations, ranked candidates and advisories from the run are read as records. An advisory becomes a potential finding, never a confirmed one.</p>
              </fieldset>
            ) : (
              <>
                <Field label="Result artifact" error={fileError} hint={`Text formats only, up to ${formatBytes(maxBytes)}. The original file is preserved with its SHA-256.`}>
                  {(p) => <input {...p} type="file" className="kit-input" accept=".json,.xml,.txt,application/json,text/xml,application/xml,text/plain" onChange={(e) => { void pick(e.target.files?.[0]); }} />}
                </Field>
                <Field label="Importer">
                  {(p) => (
                    <select {...p} className="kit-select" value={importerId} onChange={(e) => setImporterId(e.target.value)}>
                      <option value="">Detect from content</option>
                      {importers.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}
                    </select>
                  )}
                </Field>
              </>
            )}
            {chosenImporter ? (
              <div className="kit-banner">
                <Icon name="info" />
                <div><strong>{chosenImporter.name}.</strong> {chosenImporter.description} <span className="kit-muted">Supported: {chosenImporter.formatVersions}.</span>
                  <ul className="eg-plain" style={{ marginTop: 4 }}>{chosenImporter.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul></div>
              </div>
            ) : null}
          </>
        ) : (
          <>
            <div className="kit-row"><strong className="kit-grow kit-break">{job.filename}</strong>{importStatusChip(job)}</div>
            {active ? (
              <div className="kit-stack-sm" role="status" aria-live="polite">
                <div className="kit-row"><span className="kit-spinner" aria-hidden="true" /><span>{job.stage}…</span><span className="kit-muted kit-num">{job.progress}%</span></div>
                <div className="kit-progress" role="progressbar" aria-valuenow={job.progress} aria-valuemin={0} aria-valuemax={100} aria-label="Import progress"><span style={{ width: `${job.progress}%` }} /></div>
                <p className="kit-small kit-muted">The engagement is not changed until you review and commit the change set.</p>
              </div>
            ) : null}
            {job.status === "failed" ? (
              <div className="kit-banner kit-banner--error" role="alert"><Icon name="alert" /><div><strong>{job.error?.code === "invalid_format" ? "Invalid format" : "Import failed"}.</strong> {job.error?.message} The engagement is unchanged at its last committed revision.</div></div>
            ) : null}
            {job.status === "canceled" ? <div className="kit-banner"><Icon name="info" />Import canceled. Nothing was committed.</div> : null}
            {job.status === "complete" ? (
              <div className="kit-banner kit-banner--ok" role="status"><Icon name="check" />
                <span>{job.committedRevision ? `Committed as engagement revision ${job.committedRevision}: ${job.counts.add} added, ${job.counts.update} updated, ${job.counts.unchanged} unchanged${job.counts.conflict ? `, ${job.counts.conflict} kept in conflict (incoming values preserved as source observations)` : ""}.` : "No changes were needed. The engagement already contains these records, so no revision was created."}</span>
              </div>
            ) : null}
            {["awaiting-review", "complete", "committing"].includes(job.status) ? <ImportReview job={job} resolutions={resolutions} setResolutions={setResolutions} /> : null}
          </>
        )}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- export

/** The operator's current graph view as a labelled snapshot (visible nodes only). */
export function useLocalGraphSnapshot(): () => GraphSnapshot | null {
  const { visibility } = useGraphDerived();
  return () => {
    const graph = useEngage.getState().graph;
    const positions = useGraphView.getState().positions;
    if (!graph || !visibility) return null;
    const shown = graph.nodes.filter((n) => visibility.visible.has(n.id) && positions[n.id]);
    const ids = new Set(shown.map((n) => n.id));
    const drawn = canvasNodes(graph.nodes);
    return {
      nodes: shown.map((n) => {
        const p = presentNode(n);
        return { id: n.id, kind: n.entityKind, label: n.label, sublabel: p.subtitle, severity: p.severity, x: positions[n.id].x, y: positions[n.id].y };
      }),
      edges: graph.edges.filter((e) => ids.has(e.sourceNodeId) && ids.has(e.targetNodeId)).map((e) => ({ source: e.sourceNodeId, target: e.targetNodeId, relationship: e.relationship })),
      totalNodes: drawn.length,
      hiddenNodes: drawn.length - shown.length,
      note: "Graph view export",
    };
  };
}

export function ExportDialog() {
  const engagement = useEngage((s) => s.engagement)!;
  const graph = useEngage((s) => s.graph);
  const canExport = useApp((s) => s.permissions.includes("export.data"));
  const role = useApp((s) => s.user?.role);
  const snapshot = useLocalGraphSnapshot();
  const submit = useSubmit();
  const reason = canExport ? null : `Your role (${role}) is not permitted to export engagement records.`;

  const exportSvg = () => {
    const snap = snapshot();
    if (!snap || snap.nodes.length === 0) { toast.error("There is nothing visible to export."); return; }
    const svg = renderToStaticMarkup(<GraphSnapshotSvg snapshot={snap} standalone title={`${engagement.name} — graph view, revision ${graph?.revision ?? 0}`} />);
    saveBlob(new Blob([`<?xml version="1.0" encoding="UTF-8"?>\n${svg}`], { type: "image/svg+xml" }), `${engagement.name.replace(/[^\w.-]+/g, "_").slice(0, 60)}_graph_r${graph?.revision ?? 0}.svg`);
  };
  const run = (format: "json" | "findings-csv") => submit.run(async () => { await download(api.engagementExportUrl(engagement.id, format)); toast.ok("Export downloaded"); });

  return (
    <Dialog title="Export" subtitle={`${engagement.name} · revision ${graph?.revision ?? 0}`} onClose={close} footer={<Button onClick={close}>Close</Button>}>
      <div className="kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        <div className="eg-export">
          <div className="kit-grow"><strong>Graph view (SVG)</strong><p className="kit-small kit-secondary">The nodes currently drawn, at their current positions, with labels. Hidden and collapsed entities are counted in the image caption, not drawn.</p></div>
          <Button icon="download" onClick={exportSvg}>SVG</Button>
        </div>
        <div className="eg-export">
          <div className="kit-grow"><strong>Engagement records (JSON)</strong><p className="kit-small kit-secondary">All domain records and typed relationships at this revision. Evidence is exported as metadata and hashes only; artifact bytes and restricted evidence details are excluded.</p></div>
          <Button icon="download" busy={submit.busy} disabledReason={reason} onClick={() => run("json")}>JSON</Button>
        </div>
        <div className="eg-export">
          <div className="kit-grow"><strong>Findings (CSV)</strong><p className="kit-small kit-secondary">One row per finding record with severity, validation, remediation status and dates. Cells are neutralized against spreadsheet formulas.</p></div>
          <Button icon="download" busy={submit.busy} disabledReason={reason} onClick={() => run("findings-csv")}>CSV</Button>
        </div>
        <p className="kit-small kit-muted">Exports are logged in the engagement history. Graph filters do not change the JSON and CSV exports.</p>
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- activity

function JobChip({ status }: { status: string }) {
  return <Chip tone={status === "complete" ? "resolved" : status === "running" ? "warn" : "danger"}>{titleCase(status)}</Chip>;
}

const retryable = (status: string) => status === "failed" || status === "interrupted" || status === "canceled";

export function ActivityDialog() {
  const engagementId = useEngage((s) => s.engagementId)!;
  const imports = useEngage((s) => s.imports);
  const reports = useEngage((s) => s.reports);
  const discoveries = useEngage((s) => s.discoveries);
  const scans = useEngage((s) => s.scans);
  const canScan = useApp((s) => s.permissions.includes("import.run"));
  const canRunModules = useApp((s) => s.permissions.includes("module.run"));
  const [moduleRuns, setModuleRuns] = useState<ModuleRunJob[]>([]);
  const revision = useEngage((s) => s.graph?.revision);
  const [history, setHistory] = useState<Awaited<ReturnType<typeof api.history>> | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { api.history(engagementId).then(setHistory, setError); }, [engagementId, revision, imports, reports]);
  useEffect(() => { api.moduleRuns(engagementId).then(setModuleRuns, setError); }, [engagementId, revision]);
  const submit = useSubmit();
  const engage = useEngage.getState();
  const retryScan = (job: DiscoveryJob) => submit.run(async () => {
    engage.upsertDiscovery(await api.startDiscovery(engagementId, { operationId: job.operationId, nodeId: job.nodeId, ...job.settings }));
    toast.ok(`Scanning ${job.identifier} again`);
  });
  const retryEngagementScan = (job: ScanJob) => submit.run(async () => {
    engage.upsertScan(await api.startScan(engagementId, { targetsText: job.targets.join("\n"), ...job.settings }));
    toast.ok("Scanning again");
  });
  const cancelEngagementScan = (job: ScanJob) => submit.run(async () => {
    engage.upsertScan(await api.cancelScan(engagementId, job.id));
  });

  return (
    <Dialog title="Activity" subtitle="Scans, module runs, imports, report generation and the engagement's audit history." width={720} onClose={close} footer={<Button onClick={close}>Close</Button>}>
      <div className="kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        {scans.length > 0 ? (
          <section>
            <h4>Scans ({scans.length})</h4>
            <ul className="eg-activity">
              {scans.map((job) => (
                <li key={job.id}>
                  <div className="kit-row"><strong className="kit-grow kit-break">{job.identifier}</strong><JobChip status={job.status} /></div>
                  <div className="kit-small kit-muted">{job.targets.length} target{job.targets.length === 1 ? "" : "s"} · {job.settings.topPorts} ports · {job.error?.message ?? job.stage}</div>
                  <div className="kit-row-wrap">
                    {job.status === "running" ? <Button small busy={submit.busy} onClick={() => cancelEngagementScan(job)}>Cancel</Button> : null}
                    {retryable(job.status) ? <Button small icon="refresh" busy={submit.busy} disabledReason={canScan ? null : "Your role is not permitted to start scans."} onClick={() => retryEngagementScan(job)}>Retry scan</Button> : null}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        {discoveries.length > 0 ? (
          <section>
            <h4>Host discovery ({discoveries.length})</h4>
            <ul className="eg-activity">
              {discoveries.map((job) => (
                <li key={job.id}>
                  <div className="kit-row"><strong className="kit-grow kit-break">{job.identifier}</strong><JobChip status={job.status} /></div>
                  <div className="kit-small kit-muted">{job.settings.topPorts} ports · {job.error?.message ?? job.stage}</div>
                  {retryable(job.status) ? <div className="kit-row-wrap"><Button small icon="refresh" busy={submit.busy} disabledReason={canScan ? null : "Your role is not permitted to start scans."} onClick={() => retryScan(job)}>Retry scan</Button></div> : null}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        {moduleRuns.length > 0 ? (
          <section>
            <h4>Module runs ({moduleRuns.length})</h4>
            <ul className="eg-activity">
              {moduleRuns.map((run) => (
                <li key={run.id}>
                  <div className="kit-row"><strong className="kit-grow kit-break kit-mono">{run.modulePath}</strong><JobChip status={run.status} /></div>
                  <div className="kit-small kit-muted">{run.identifier}:{run.port}/{run.transport} · {run.error?.message ?? (run.detail || run.stage)}</div>
                  {/* Retrying opens the module list: every launch needs its own authorization. */}
                  {retryable(run.status) ? <div className="kit-row-wrap"><Button small icon="refresh" disabledReason={canRunModules ? null : "Your role is not permitted to run modules."} onClick={() => engage.openDialog({ type: "modules", nodeId: run.nodeId })}>Retry…</Button></div> : null}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        <section>
          <h4>Imports ({imports.length})</h4>
          {imports.length === 0 ? <p className="kit-muted">No imports yet.</p> : (
            <ul className="eg-activity">
              {imports.map((job) => (
                <li key={job.id}>
                  <div className="kit-row"><strong className="kit-grow kit-break">{job.filename}</strong>{importStatusChip(job)}</div>
                  <div className="kit-small kit-muted">{job.importerName} · {job.createdByName} · {formatRelative(job.createdAt)} · {job.stage}{job.error ? ` — ${job.error.message}` : ""}</div>
                  {ACTIVE.includes(job.status) ? <div className="kit-progress"><span style={{ width: `${job.progress}%` }} /></div> : null}
                  <div className="kit-row-wrap">
                    {job.status === "awaiting-review" ? <Button small variant="primary" onClick={() => engage.openDialog({ type: "import", jobId: job.id })}>Review change set</Button> : null}
                    {["complete"].includes(job.status) ? <Button small onClick={() => engage.openDialog({ type: "import", jobId: job.id })}>View result</Button> : null}
                    {["pending", "processing", "awaiting-review"].includes(job.status) ? <Button small busy={submit.busy} onClick={() => submit.run(async () => { engage.upsertImport(await api.cancelImport(engagementId, job.id)); })}>Cancel</Button> : null}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section>
          <h4>Reports ({reports.length})</h4>
          {reports.length === 0 ? <p className="kit-muted">No reports yet.</p> : (
            <ul className="eg-activity">
              {reports.map((r) => (
                <li key={r.id}>
                  <div className="kit-row"><strong className="kit-grow kit-break">{r.title} <span className="kit-muted">v{r.version}</span></strong><Chip tone={r.status === "published" ? "resolved" : r.status === "failed" ? "danger" : r.status === "in-review" ? "warn" : undefined}>{titleCase(r.status)}</Chip></div>
                  <div className="kit-small kit-muted">{r.createdByName} · {formatRelative(r.createdAt)} · {r.stage}</div>
                  {r.status === "generating" ? <div className="kit-progress"><span style={{ width: `${r.progress}%` }} /></div> : null}
                  <div className="kit-row-wrap">
                    {r.status !== "canceled" && r.status !== "failed" ? <Button small onClick={() => engage.openDialog({ type: "report", reportId: r.id })}>Open</Button> : null}
                    {r.status === "generating" ? <Button small busy={submit.busy} onClick={() => submit.run(async () => { engage.upsertReport(await api.cancelReport(engagementId, r.id)); })}>Cancel</Button> : null}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section>
          <h4>Engagement history</h4>
          {error ? <ErrorBanner error={error} /> : !history ? <Loading /> : (
            <ol className="eg-history">
              {history.slice(0, 80).map((h) => (
                <li key={h.id} className={cx(h.outcome !== "ok" && "is-failed")}>
                  <div className="kit-break">{h.summary}</div>
                  <div className="kit-small kit-muted"><strong>{h.actorName}</strong> · {formatDateTime(h.at)} · revision {h.engagementRevision}{h.outcome !== "ok" ? ` · ${h.outcome}` : ""}</div>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </Dialog>
  );
}

