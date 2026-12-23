// Report dialog: choose a predefined template and scope, generate a draft from an
// immutable snapshot, preview it, edit the narrative, then review and publish.

import { useEffect, useMemo, useRef, useState } from "react";
import {
  REMEDIATION_STATES, SEVERITIES, VALIDATION_STATES, type Finding, type ReportOptions, type ReportRecord,
} from "../../shared/contracts.ts";
import { summarySentences } from "../../shared/security-report-model.ts";
import { api, download } from "../api.ts";
import { useApp } from "../app-store.ts";
import { formatDateTime, plural, titleCase } from "../format.ts";
import { Icon } from "../icons.tsx";
import { exportStandaloneHtml, FindingsReport, statusChip } from "../report/findings-report-page.tsx";
import { Button, CheckGroup, cx, Dialog, ErrorBanner, Field, Loading, SeverityChip, toast, useSubmit } from "../ui.tsx";
import { useLocalGraphSnapshot } from "./Dialogs.tsx";
import { useEngage } from "./engage-store.ts";
import { activeFilterCount } from "./graph-model.ts";

const close = () => useEngage.getState().openDialog(null);

function ConfigureReport({ initialTemplate, initialFindingId, onCreated }: { initialTemplate?: string; initialFindingId?: string; onCreated: (r: ReportRecord) => void }) {
  const engagement = useEngage((s) => s.engagement)!;
  const graph = useEngage((s) => s.graph)!;
  const reports = useEngage((s) => s.reports);
  const graphFilters = useEngage((s) => s.filters);
  const templates = useApp((s) => s.templates);
  const getSnapshot = useLocalGraphSnapshot();
  const assets = useMemo(() => graph.nodes.filter((n) => n.entity.kind === "asset"), [graph]);
  const findings = useMemo(() => graph.nodes.filter((n) => n.entity.kind === "finding").map((n) => n.entity as Finding), [graph]);
  const published = reports.filter((r) => r.status === "published");

  const [templateId, setTemplateId] = useState(initialTemplate ?? "technical-assessment");
  const template = templates.find((t) => t.id === templateId) ?? templates[0];
  const [title, setTitle] = useState("");
  const [audience, setAudience] = useState("");
  const [brief, setBrief] = useState("");
  const [mode, setMode] = useState<"all" | "selected">(initialFindingId ? "selected" : "all");
  const [assetIds, setAssetIds] = useState<string[]>([]);
  const [findingIds, setFindingIds] = useState<string[]>(initialFindingId ? [initialFindingId] : []);
  const [severities, setSeverities] = useState([...SEVERITIES]);
  const [validation, setValidation] = useState([...VALIDATION_STATES]);
  const [remediation, setRemediation] = useState([...REMEDIATION_STATES]);
  const [include, setInclude] = useState({ graph: true, evidenceAppendix: true, inventory: true, remediation: true });
  const [redaction, setRedaction] = useState<ReportOptions["redaction"]>("approved-derivatives-only");
  const [baselineReportId, setBaselineReportId] = useState("");
  const idempotencyKey = useRef(crypto.randomUUID());
  const submit = useSubmit();

  useEffect(() => { if (template.requiresSingleFinding) setMode("selected"); }, [template]);
  const effectiveTitle = title || `${template.name} — ${engagement.name}`;

  // Predicted inclusion, using the same rules the service applies to the snapshot.
  const predicted = useMemo(() => {
    const scoped = mode === "all" ? findings : findings.filter((f) => assetIds.includes(f.assetId) || findingIds.includes(f.id));
    const included = scoped.filter((f) => severities.includes(f.severity) && validation.includes(f.validation) && remediation.includes(f.remediationStatus));
    return { scoped: scoped.length, included: included.length, total: findings.length };
  }, [findings, mode, assetIds, findingIds, severities, validation, remediation]);

  const scopeError = template.requiresSingleFinding && !(findingIds.length === 1 && assetIds.length === 0)
    ? "This template reports exactly one finding. Select a single finding and no assets."
    : mode === "selected" && assetIds.length + findingIds.length === 0 ? "Select at least one asset or finding." : null;

  const generate = () => submit.run(async () => {
    const snap = include.graph ? getSnapshot() : null;
    const options: ReportOptions = {
      templateId: template.id, title: effectiveTitle, audience: audience || template.audience, brief,
      scope: { mode, assetIds: mode === "selected" ? assetIds : [], findingIds: mode === "selected" ? findingIds : [] },
      severities, validation, remediation, include, redaction, baselineReportId: baselineReportId || null,
    };
    const graphView = snap ? { positions: Object.fromEntries(snap.nodes.map((n) => [n.id, { x: n.x, y: n.y }])), visibleNodeIds: snap.nodes.map((n) => n.id) } : null;
    // The key is reused if this request is retried, so a retry cannot create a second draft.
    const record = await api.createReport(engagement.id, { options, graphView, idempotencyKey: idempotencyKey.current });
    useEngage.getState().upsertReport(record);
    onCreated(record);
  });
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

  return (
    <div className="rd-config">
      <div className="rd-config__main kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        <fieldset className="kit-fieldset">
          <legend>1. Template</legend>
          <div className="eg-choices">
            {templates.map((t) => (
              <label key={t.id} className={cx("eg-choice", t.id === template.id && "is-selected")}>
                <input type="radio" name="template" checked={t.id === template.id} onChange={() => setTemplateId(t.id)} />
                <span className="kit-grow"><strong>{t.name}</strong> <span className="kit-muted kit-small">v{t.version}</span>
                  <span className="kit-small kit-secondary" style={{ display: "block" }}>{t.description}</span>
                  <span className="kit-small kit-muted">Audience: {t.audience} · Output: {t.outputs.map((o) => o.toUpperCase()).join(", ")}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Title" error={submit.fields.Title}>{(p) => <input {...p} className="kit-input" value={title} placeholder={effectiveTitle} onChange={(e) => setTitle(e.target.value)} />}</Field></div>
          <div className="kit-grow"><Field label="Audience">{(p) => <input {...p} className="kit-input" value={audience} placeholder={template.audience} onChange={(e) => setAudience(e.target.value)} />}</Field></div>
        </div>
        <Field label="Narrative brief" optional hint="Context for whoever writes the narrative. It is stored with the report options; it never changes figures or findings.">
          {(p) => <textarea {...p} className="kit-textarea" style={{ minHeight: 52 }} value={brief} onChange={(e) => setBrief(e.target.value)} />}
        </Field>

        <fieldset className="kit-fieldset">
          <legend>2. Scope</legend>
          <div className="kit-row">
            <label className="kit-check"><input type="radio" name="scope" checked={mode === "all"} disabled={template.requiresSingleFinding} onChange={() => setMode("all")} />Entire engagement</label>
            <label className="kit-check"><input type="radio" name="scope" checked={mode === "selected"} onChange={() => setMode("selected")} />Selected assets and findings</label>
          </div>
          {mode === "selected" ? (
            <div className="rd-scope">
              {!template.requiresSingleFinding ? (
                <div>
                  <div className="kit-label">Assets (with everything recorded for them)</div>
                  <div className="rd-scope__list">{assets.map((a) => (<label key={a.entityId} className="kit-check"><input type="checkbox" checked={assetIds.includes(a.entityId)} onChange={() => setAssetIds(toggle(assetIds, a.entityId))} /><span className="kit-mono">{a.label}</span></label>))}</div>
                </div>
              ) : null}
              <div>
                <div className="kit-label">Findings</div>
                <div className="rd-scope__list">
                  {findings.length === 0 ? <span className="kit-muted kit-small">No findings recorded.</span> : findings.map((f) => (
                    <label key={f.id} className="kit-check">
                      <input type={template.requiresSingleFinding ? "radio" : "checkbox"} name="rd-finding" checked={findingIds.includes(f.id)}
                        onChange={() => setFindingIds(template.requiresSingleFinding ? [f.id] : toggle(findingIds, f.id))} />
                      <SeverityChip severity={f.severity} /><span className="kit-break">{f.title}</span>
                    </label>
                  ))}
                </div>
              </div>
            </div>
          ) : null}
          {scopeError ? <p className="kit-field-error" role="alert">{scopeError}</p> : null}
        </fieldset>

        <fieldset className="kit-fieldset">
          <legend>3. Included states</legend>
          <div className="kit-stack-sm">
            <CheckGroup legend="Severity" options={SEVERITIES} value={severities} onChange={(v) => setSeverities(v)} />
            <CheckGroup legend="Validation" options={VALIDATION_STATES} value={validation} onChange={(v) => setValidation(v)} />
            <CheckGroup legend="Remediation" options={REMEDIATION_STATES} value={remediation} onChange={(v) => setRemediation(v)} />
          </div>
        </fieldset>

        <fieldset className="kit-fieldset">
          <legend>4. Sections</legend>
          <div className="kit-row-wrap" style={{ gap: "4px 16px" }}>
            {([["graph", "Graph snapshot"], ["evidenceAppendix", "Evidence appendix"], ["inventory", "Asset inventory"], ["remediation", "Remediation actions"]] as const).map(([key, label]) => {
              const used = template.sections.some((sec) => sec.optionalBy === key);
              return <label key={key} className="kit-check" title={used ? undefined : "This template has no such section"}><input type="checkbox" disabled={!used} checked={used && include[key]} onChange={(e) => setInclude({ ...include, [key]: e.target.checked })} />{label}</label>;
            })}
          </div>
        </fieldset>

        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow">
            <Field label="5. Evidence in the report" hint="Server policy: only reviewer-approved evidence can appear, and redacted derivatives replace originals where they exist.">
              {(p) => (
                <select {...p} className="kit-select" value={redaction} onChange={(e) => setRedaction(e.target.value as ReportOptions["redaction"])}>
                  <option value="approved-derivatives-only">Approved excerpts (redacted derivatives where available)</option>
                  <option value="metadata-only">Metadata and hashes only</option>
                </select>
              )}
            </Field>
          </div>
          <div className="kit-grow">
            <Field label="Baseline for comparison" optional hint="A published report of this engagement. Adds new / fixed / reopened figures.">
              {(p) => (
                <select {...p} className="kit-select" value={baselineReportId} onChange={(e) => setBaselineReportId(e.target.value)}>
                  <option value="">No baseline</option>
                  {published.map((r) => <option key={r.id} value={r.id}>{r.title} v{r.version} ({formatDateTime(r.publishedAt)})</option>)}
                </select>
              )}
            </Field>
          </div>
        </div>
      </div>

      <aside className="rd-config__side kit-stack">
        <div className="kit-card rd-card">
          <h3>This report will include</h3>
          <p className="rd-big">{predicted.included} <span className="kit-secondary">of {plural(predicted.total, "finding")}</span></p>
          <ul className="eg-plain">
            {predicted.total - predicted.scoped > 0 ? <li>{predicted.total - predicted.scoped} outside the selected scope</li> : null}
            {predicted.scoped - predicted.included > 0 ? <li>{predicted.scoped - predicted.included} excluded by severity, validation or remediation options</li> : null}
            {predicted.total === predicted.included ? <li>Nothing is excluded by scope or state options</li> : null}
            <li>Evidence content appears only when approved; the rest is referenced by hash</li>
          </ul>
          {predicted.included === 0 ? <p className="kit-small kit-secondary">The report will state that no findings are included. Nothing is invented to fill the template.</p> : null}
        </div>
        {activeFilterCount(graphFilters) > 0 ? (
          <div className="kit-banner kit-banner--info"><Icon name="info" /><span>Graph filters are active, but they do not change report scope. Only the options here decide what is included.{include.graph ? " The graph snapshot shows the nodes currently drawn." : ""}</span></div>
        ) : null}
        <div className="kit-banner"><Icon name="lock" /><span>The draft is built from engagement revision <strong>{graph.revision}</strong> as an immutable snapshot. Later edits to findings do not change it; a refresh creates a new version.</span></div>
        <Button variant="primary" icon="report" busy={submit.busy} disabledReason={scopeError} onClick={generate}>Generate draft</Button>
      </aside>
    </div>
  );
}

function ReportView({ reportId, onNew }: { reportId: string; onNew: () => void }) {
  const engagementId = useEngage((s) => s.engagementId)!;
  const listed = useEngage((s) => s.reports.find((r) => r.id === reportId));
  const templates = useApp((s) => s.templates);
  const canPublish = useApp((s) => s.permissions.includes("report.publish"));
  const canDraft = useApp((s) => s.permissions.includes("report.draft"));
  const role = useApp((s) => s.user?.role);
  const getSnapshot = useLocalGraphSnapshot();
  const [record, setRecord] = useState<ReportRecord | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [narrative, setNarrative] = useState("");
  const [approved, setApproved] = useState(false);
  const submit = useSubmit();
  const seq = useRef(0);

  const load = () => {
    const mine = ++seq.current;
    api.report(engagementId, reportId).then(
      (r) => { if (mine !== seq.current) return; setLoadError(null); setRecord(r); setNarrative(r.reviewedNarrative); },
      (err) => { if (mine === seq.current) setLoadError(err); },
    );
  };
  // Reload when the listed status/revision changes (driven by events), and poll while generating.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [engagementId, reportId, listed?.status, listed?.revision]);
  useEffect(() => {
    if (listed && listed.status !== "generating") return;
    const t = setInterval(() => { void useEngage.getState().refreshLists(); }, 1200);
    return () => clearInterval(t);
  }, [listed]);

  const current = record && listed && listed.revision >= record.revision ? { ...record, ...listed, snapshot: record.snapshot } : record ?? (listed ? { ...listed, snapshot: null } : null);
  if (loadError && !current) return <ErrorBanner error={loadError} onRetry={load} />;
  if (!current) return <Loading label="Loading report…" />;
  const template = templates.find((t) => t.id === current.templateId);
  const editable = current.status === "draft" || current.status === "in-review";
  const dirty = editable && narrative !== current.reviewedNarrative;
  const apply = (r: ReportRecord) => { setRecord(r); setNarrative(r.reviewedNarrative); useEngage.getState().upsertReport({ ...r, snapshot: undefined }); };

  const saveNarrative = () => submit.run(async () => { apply(await api.patchReport(engagementId, reportId, { reviewedNarrative: narrative, expectedRevision: current.revision })); toast.ok("Narrative saved"); });
  const request = () => submit.run(async () => { apply(await api.requestReview(engagementId, reportId, current.revision)); toast.ok("Sent for review"); });
  const publish = () => submit.run(async () => { apply(await api.publishReport(engagementId, reportId, current.revision)); setApproved(false); toast.ok(`Published version ${current.version}`); });
  const newVersion = () => submit.run(async () => {
    const snap = getSnapshot();
    const graphView = snap ? { positions: Object.fromEntries(snap.nodes.map((n) => [n.id, { x: n.x, y: n.y }])), visibleNodeIds: snap.nodes.map((n) => n.id) } : null;
    const next = await api.newReportVersion(engagementId, reportId, graphView);
    useEngage.getState().upsertReport(next);
    useEngage.getState().openDialog({ type: "report", reportId: next.id });
  });
  const insertSummary = () => {
    if (!current.snapshot) return;
    const text = summarySentences(current.snapshot.deterministicSummary).join(" ");
    setNarrative((n) => (n.trim() ? `${n.trim()}\n\n${text}` : text));
  };
  const act = (fn: () => Promise<void>) => submit.run(fn);

  return (
    <div className="rd-view">
      <aside className="rd-view__side kit-stack">
        <div className="kit-row-wrap">{statusChip(current)}<span className="kit-small kit-muted">revision {current.engagementRevision ?? "—"}</span></div>
        {submit.error ? <ErrorBanner error={submit.error} action={<Button small icon="refresh" onClick={load}>Reload</Button>} /> : null}
        {current.status === "generating" ? (
          <div className="kit-stack-sm" role="status" aria-live="polite">
            <div className="kit-row"><span className="kit-spinner" aria-hidden="true" />{current.stage}…</div>
            <div className="kit-progress" role="progressbar" aria-valuenow={current.progress} aria-valuemin={0} aria-valuemax={100} aria-label="Report generation progress"><span style={{ width: `${current.progress}%` }} /></div>
            <p className="kit-small kit-muted">Generation continues if you close this dialog. Find it again under Activity.</p>
            <Button small onClick={() => act(async () => { useEngage.getState().upsertReport(await api.cancelReport(engagementId, reportId)); })}>Cancel generation</Button>
          </div>
        ) : null}
        {current.status === "failed" ? <div className="kit-banner kit-banner--error" role="alert"><Icon name="alert" /><span>{current.error?.message ?? "Report generation failed."}</span></div> : null}
        {current.status === "canceled" ? <div className="kit-banner"><Icon name="info" />Generation was canceled. Nothing was published.</div> : null}

        {editable ? (
          <>
            <div className="kit-field">
              <label htmlFor="rd-narrative">Reviewed narrative (Markdown)</label>
              <textarea id="rd-narrative" className="kit-textarea" style={{ minHeight: 150 }} value={narrative} disabled={!canDraft} onChange={(e) => setNarrative(e.target.value)}
                placeholder="Optional. Summarize the structured results for the audience. Do not add figures, identifiers or outcomes that are not in the snapshot." />
              <span className="kit-field-hint">Narrative is text only: all counts, dates and findings come from the snapshot.</span>
            </div>
            <div className="kit-row-wrap">
              <Button small onClick={insertSummary} disabled={!current.snapshot || !canDraft}>Insert computed summary</Button>
              <Button small variant="primary" busy={submit.busy} disabled={!dirty} onClick={saveNarrative}>Save narrative</Button>
            </div>
            <hr className="rd-rule" />
            {current.status === "draft" ? (
              <Button icon="eye" busy={submit.busy} disabled={dirty} disabledReason={canDraft ? (dirty ? "Save the narrative first." : null) : `Your role (${role}) cannot request review.`} onClick={request}>Request review</Button>
            ) : <p className="kit-small kit-secondary">Review requested by {current.reviewRequestedBy}. Editing the narrative returns it to draft.</p>}
            <div className="kit-stack-sm rd-publish">
              <strong>Publish</strong>
              <label className="kit-check" style={{ alignItems: "flex-start" }}>
                <input type="checkbox" checked={approved} disabled={!canPublish} onChange={(e) => setApproved(e.target.checked)} style={{ marginTop: 3 }} />
                <span>I have reviewed this draft, its scope, exclusions and evidence, and approve it for publication.</span>
              </label>
              <Button variant="primary" icon="check" busy={submit.busy}
                disabledReason={!canPublish ? `Publishing needs a reviewer. Your role (${role}) can prepare drafts and request review.` : dirty ? "Save the narrative first." : !approved ? "Confirm that you have reviewed the draft." : null}
                onClick={publish}>Publish version {current.version}</Button>
              {!canPublish ? <p className="kit-small kit-muted">Publishing needs a reviewer or administrator. Switch the mock user in the top bar to try it.</p> : null}
            </div>
          </>
        ) : null}

        {current.status === "published" ? (
          <div className="kit-banner kit-banner--ok"><Icon name="lock" />
            <span className="kit-break">Published by {current.publishedByName} on {formatDateTime(current.publishedAt)}. This version is immutable. Content SHA-256 <span className="kit-mono">{current.contentHash?.slice(0, 20)}…</span></span>
          </div>
        ) : null}

        {current.snapshot && template ? (
          <>
            <hr className="rd-rule" />
            <strong>Export</strong>
            <div className="kit-row-wrap">
              <a className="kit-btn kit-btn--sm" href={`#/report/${engagementId}/${reportId}`} target="_blank" rel="noreferrer"><Icon name="print" size={13} />Print view / PDF</a>
              <Button small icon="download" onClick={() => act(() => exportStandaloneHtml(current, template))}>HTML</Button>
              <Button small icon="download" onClick={() => act(() => download(api.reportExportUrl(engagementId, reportId, "json")))}>JSON</Button>
              {template.outputs.includes("csv") ? <Button small icon="download" onClick={() => act(() => download(api.reportExportUrl(engagementId, reportId, "csv")))}>CSV</Button> : null}
            </div>
            <p className="kit-small kit-muted">PDF is produced by the browser from the print view (A4, repeated header, page numbers).{current.status !== "published" ? " Draft exports are marked as drafts." : ""}</p>
          </>
        ) : null}
        <hr className="rd-rule" />
        <div className="kit-row-wrap">
          {["published", "draft", "in-review"].includes(current.status) ? <Button small icon="refresh" busy={submit.busy} disabledReason={canDraft ? null : `Your role (${role}) cannot generate reports.`} onClick={newVersion}>New version from current data</Button> : null}
          <Button small icon="plus" onClick={onNew} disabledReason={canDraft ? null : `Your role (${role}) cannot generate reports.`}>New report</Button>
        </div>
      </aside>
      <div className="rd-view__preview" aria-label="Report preview">
        {current.snapshot && template ? <FindingsReport record={{ ...current, reviewedNarrative: editable ? narrative : current.reviewedNarrative }} template={template} />
          : current.status === "generating" ? <Loading label="Preparing preview…" /> : <p className="kit-muted" style={{ padding: 24 }}>No preview is available for this report.</p>}
      </div>
    </div>
  );
}

export function ReportDialog({ templateId, findingId, reportId }: { templateId?: string; findingId?: string; reportId?: string }) {
  const reports = useEngage((s) => s.reports);
  const canDraft = useApp((s) => s.permissions.includes("report.draft"));
  const role = useApp((s) => s.user?.role);
  const [openId, setOpenId] = useState<string | null>(reportId ?? null);
  useEffect(() => { setOpenId(reportId ?? null); }, [reportId]);
  const visible = reports.filter((r) => r.status !== "canceled");

  return (
    <Dialog title="Generate report" width={1180} onClose={close}
      subtitle="Template-based, from an immutable engagement snapshot. Figures are computed, never written by hand or by a model.">
      <div className="rd">
        <div className="rd-bar">
          <label className="kit-label" htmlFor="rd-open">Report</label>
          <select id="rd-open" className="kit-select" style={{ maxWidth: 520 }} value={openId ?? ""} onChange={(e) => setOpenId(e.target.value || null)}>
            <option value="">New report…</option>
            {visible.map((r) => <option key={r.id} value={r.id}>{r.title} — v{r.version} · {titleCase(r.status)}{r.status === "published" ? ` ${formatDateTime(r.publishedAt)}` : ""}</option>)}
          </select>
        </div>
        {openId ? <ReportView key={openId} reportId={openId} onNew={() => setOpenId(null)} />
          : canDraft ? <ConfigureReport initialTemplate={templateId} initialFindingId={findingId} onCreated={(r) => setOpenId(r.id)} />
          : <div className="kit-banner kit-banner--warn"><Icon name="info" /><span>Your role ({role}) cannot generate reports. Open an existing report from the list above.</span></div>}
      </div>
    </Dialog>
  );
}
