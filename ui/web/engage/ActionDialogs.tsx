// Forms opened by contextual actions. Each records an explicit operator decision or
// evidence with optimistic concurrency; none performs a network operation on an asset.

import { useEffect, useState } from "react";
import {
  DISPOSITIONS, evidenceRelationshipsFor, RELEVANCE_STATES, REMEDIATION_STATES, SEVERITIES, VALIDATION_STATES, VERIFICATION_STATES,
  type Evidence, type Finding, type GraphNode, type Observation, type Remediation, type Severity,
} from "../../shared/contracts.ts";
import { api, ApiFailure, type AdvisoryResponse, type DiscoveryJob, type ModuleCandidate, type ModuleResponse, type ModuleRunJob } from "../api.ts";
import { useApp } from "../app-store.ts";
import { formatBytes, formatDate, fromDateInput, titleCase, toDateInput } from "../format.ts";
import { Icon } from "../icons.tsx";
import { Button, Chip, Dialog, ErrorBanner, EvidenceStateChips, Field, Loading, SeverityChip, toast, useSubmit, VALIDATION_META } from "../ui.tsx";
import { afterWrite, nodeById, useEngage } from "./engage-store.ts";

const close = () => useEngage.getState().openDialog(null);

/** Conflict responses offer a reload instead of silently overwriting someone else's change. */
function FormError({ error, onReload }: { error: unknown; onReload?: () => void }) {
  if (!error) return null;
  const conflict = error instanceof ApiFailure && error.kind === "conflict";
  // Reloading means discarding this form's values for the committed ones, so the user can see
  // the other operator's change before deciding what to do. Refreshing the graph alone leaves
  // the stale text in the inputs and invites the same overwrite again.
  const reload = () => {
    if (onReload) onReload();
    void afterWrite();
  };
  return <ErrorBanner error={error} action={conflict ? <Button small icon="refresh" onClick={reload}>Reload latest</Button> : undefined} />;
}

function Footer({ busy, onSubmit, label, disabled }: { busy: boolean; onSubmit: () => void; label: string; disabled?: boolean }) {
  return <><Button onClick={close} disabled={busy}>Cancel</Button><Button variant="primary" busy={busy} disabled={disabled} onClick={onSubmit}>{label}</Button></>;
}

function useNode<K extends GraphNode["entity"]["kind"]>(nodeId: string, kind: K) {
  const graph = useEngage((s) => s.graph);
  const node = nodeById(graph, nodeId);
  if (!node || node.entity.kind !== kind) return null;
  return { node, entity: node.entity as Extract<GraphNode["entity"], { kind: K }> };
}

// ---------------------------------------------------------------- findings

function ReviewFinding({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "finding");
  const engagementId = useEngage((s) => s.engagementId)!;
  const mayDecide = useApp((s) => s.permissions.includes("finding.confirm-by-decision"));
  const f = found?.entity as Finding | undefined;
  const [validation, setValidation] = useState(f?.validation ?? "unreviewed");
  const [disposition, setDisposition] = useState(f?.disposition ?? "active");
  const [rationale, setRationale] = useState("");
  const [risk, setRisk] = useState({ owner: f?.dispositionDetail?.owner ?? "", approver: f?.dispositionDetail?.approver ?? "", expiry: toDateInput(f?.dispositionDetail?.expiry), compensatingControls: f?.dispositionDetail?.compensatingControls ?? "" });
  const [supporting, setSupporting] = useState<number | null>(null);
  const submit = useSubmit();
  useEffect(() => {
    api.node(engagementId, nodeId).then((d) => setSupporting(d.evidence.filter((e) => e.relationship === "supports").length), () => setSupporting(null));
  }, [engagementId, nodeId, f?.revision]);
  if (!f) return null;
  const save = () => submit.run(async () => {
    await api.reviewFinding(engagementId, f.id, {
      validation, disposition, rationale, expectedRevision: f.revision,
      ...(disposition === "accepted-risk" ? { dispositionDetail: { ...risk, expiry: fromDateInput(risk.expiry) } } : {}),
    });
    await afterWrite();
    toast.ok("Validation decision recorded");
    close();
  });
  const needsEvidence = validation === "confirmed" && supporting === 0;
  return (
    <Dialog title="Update validation status" subtitle={f.title} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Record decision" />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <div className="kit-banner"><Icon name="info" /><span>Severity (<strong>{titleCase(f.severity)}</strong>) is not changed here. Validation records whether the weakness is supported by evidence on this asset.</span></div>
        <Field label="Validation status" error={submit.fields.validation}>
          {(p) => (
            <select {...p} className="kit-select" value={validation} onChange={(e) => setValidation(e.target.value as Finding["validation"])}>
              {VALIDATION_STATES.map((v) => <option key={v} value={v}>{VALIDATION_META[v].label}</option>)}
            </select>
          )}
        </Field>
        {needsEvidence ? (
          <div className={`kit-banner ${mayDecide ? "kit-banner--warn" : "kit-banner--error"}`}>
            <Icon name="alert" />
            <span>{mayDecide
              ? "No supporting evidence is linked. As a reviewer you can confirm by explicit decision; the rationale below becomes the record."
              : "No supporting evidence is linked. Link supporting evidence first, or ask a reviewer to confirm by explicit decision. Version correlation alone is not sufficient."}</span>
          </div>
        ) : supporting !== null && validation === "confirmed" ? <p className="kit-small kit-secondary">{supporting} supporting evidence item{supporting === 1 ? " is" : "s are"} linked.</p> : null}
        <Field label="Disposition">
          {(p) => (
            <select {...p} className="kit-select" value={disposition} onChange={(e) => setDisposition(e.target.value as Finding["disposition"])}>
              {DISPOSITIONS.map((d) => <option key={d} value={d}>{titleCase(d)}</option>)}
            </select>
          )}
        </Field>
        {disposition === "accepted-risk" ? (
          <div className="kit-stack-sm eg-subform">
            <div className="kit-row" style={{ alignItems: "flex-start" }}>
              <div className="kit-grow"><Field label="Risk owner">{(p) => <input {...p} className="kit-input" value={risk.owner} onChange={(e) => setRisk({ ...risk, owner: e.target.value })} />}</Field></div>
              <div className="kit-grow"><Field label="Approver">{(p) => <input {...p} className="kit-input" value={risk.approver} onChange={(e) => setRisk({ ...risk, approver: e.target.value })} />}</Field></div>
            </div>
            <Field label="Expiry" optional>{(p) => <input {...p} type="date" className="kit-input" value={risk.expiry} onChange={(e) => setRisk({ ...risk, expiry: e.target.value })} />}</Field>
            <Field label="Compensating controls" optional>{(p) => <textarea {...p} className="kit-textarea" value={risk.compensatingControls} onChange={(e) => setRisk({ ...risk, compensatingControls: e.target.value })} />}</Field>
          </div>
        ) : null}
        <Field label="Rationale" error={submit.fields.rationale ?? submit.fields.Rationale} hint="Required. Recorded with your name and the time in the finding's history.">
          {(p) => <textarea {...p} className="kit-textarea" value={rationale} onChange={(e) => setRationale(e.target.value)} autoFocus />}
        </Field>
      </div>
    </Dialog>
  );
}

function EditFinding({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "finding");
  const engagementId = useEngage((s) => s.engagementId)!;
  const f = found?.entity as Finding | undefined;
  // The revision is captured with the values, not read live. A revision event can refresh the
  // graph while this dialog is open; if the form then submitted the refreshed revision with its
  // own older text, the server's concurrency check would pass and quietly overwrite the other
  // operator's change. Submitting the captured revision turns that into a visible conflict.
  const [baseline, setBaseline] = useState(() => f?.revision ?? 0);
  const [form, setForm] = useState({
    title: f?.title ?? "", severity: f?.severity ?? "unknown", severityRationale: "", description: f?.description ?? "", impact: f?.impact ?? "",
    recommendation: f?.recommendation ?? "", limitations: f?.limitations ?? "", exposure: f?.exposure ?? "unknown", assetImportance: f?.assetImportance ?? "unknown",
  });
  const submit = useSubmit();
  if (!f) return null;
  const set = (patch: Partial<typeof form>) => setForm((cur) => ({ ...cur, ...patch }));
  const severityChanged = form.severity !== f.severity;
  // Explicit reload: take the committed finding's values and revision, discarding this form's.
  const reload = () => {
    setForm({
      title: f.title, severity: f.severity, severityRationale: "", description: f.description,
      impact: f.impact, recommendation: f.recommendation, limitations: f.limitations,
      exposure: f.exposure, assetImportance: f.assetImportance,
    });
    setBaseline(f.revision);
  };
  const save = () => submit.run(async () => {
    const { severityRationale, ...rest } = form;
    await api.updateFinding(engagementId, f.id, { ...rest, ...(severityChanged ? { severityRationale } : {}), expectedRevision: baseline });
    await afterWrite();
    toast.ok("Finding updated");
    close();
  });
  return (
    <Dialog title="Edit severity and description" subtitle={f.title} width={640} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Save changes" />}>
      <div className="kit-stack">
        <FormError error={submit.error} onReload={reload} />
        <Field label="Title" error={submit.fields.title}>{(p) => <input {...p} className="kit-input" value={form.title} onChange={(e) => set({ title: e.target.value })} />}</Field>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Severity">{(p) => <select {...p} className="kit-select" value={form.severity} onChange={(e) => set({ severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>}</Field></div>
          <div className="kit-grow"><Field label="Exposure">{(p) => <select {...p} className="kit-select" value={form.exposure} onChange={(e) => set({ exposure: e.target.value as Finding["exposure"] })}>{["internet-facing", "internal", "unknown"].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>}</Field></div>
          <div className="kit-grow"><Field label="Asset importance">{(p) => <select {...p} className="kit-select" value={form.assetImportance} onChange={(e) => set({ assetImportance: e.target.value as Finding["assetImportance"] })}>{["high", "medium", "low", "unknown"].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>}</Field></div>
        </div>
        {severityChanged ? (
          <Field label={`Rationale for changing severity from ${f.severity} to ${form.severity}`} error={submit.fields["Severity rationale"] ?? submit.fields.severityRationale} hint="Required when severity changes. Severity stays independent of validation status.">
            {(p) => <textarea {...p} className="kit-textarea" value={form.severityRationale} onChange={(e) => set({ severityRationale: e.target.value })} />}
          </Field>
        ) : <p className="kit-small kit-muted">Current rationale: {f.severityRationale || "not recorded"}</p>}
        <Field label="Description">{(p) => <textarea {...p} className="kit-textarea" value={form.description} onChange={(e) => set({ description: e.target.value })} />}</Field>
        <Field label="Impact">{(p) => <textarea {...p} className="kit-textarea" value={form.impact} onChange={(e) => set({ impact: e.target.value })} />}</Field>
        <Field label="Recommendation">{(p) => <textarea {...p} className="kit-textarea" value={form.recommendation} onChange={(e) => set({ recommendation: e.target.value })} />}</Field>
        <Field label="Limitations">{(p) => <textarea {...p} className="kit-textarea" value={form.limitations} onChange={(e) => set({ limitations: e.target.value })} />}</Field>
      </div>
    </Dialog>
  );
}

function RecordFinding({ nodeId }: { nodeId: string }) {
  const graph = useEngage((s) => s.graph);
  const engagementId = useEngage((s) => s.engagementId)!;
  const node = nodeById(graph, nodeId);
  const [form, setForm] = useState({ title: "", severity: "unknown" as Severity, severityRationale: "", description: "", impact: "", recommendation: "", limitations: "", cve: "", cwe: "", cveStatus: "unknown" });
  const submit = useSubmit();
  if (!node) return null;
  const set = (patch: Partial<typeof form>) => setForm((cur) => ({ ...cur, ...patch }));
  const ids = (text: string) => text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  const save = () => submit.run(async () => {
    const { cve, cwe, ...rest } = form;
    const res = await api.recordFinding(engagementId, { ...rest, cve: ids(cve), cwe: ids(cwe), subjectNodeId: nodeId });
    await afterWrite();
    toast.ok("Potential finding recorded");
    close();
    setTimeout(() => useEngage.getState().select([res.nodeId], { focus: true }), 350);
  });
  return (
    <Dialog title="Record potential finding" subtitle={`Against ${node.label}. It starts as potential and needs a validation decision.`} width={640} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Record finding" />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <Field label="Title" error={submit.fields.Title ?? submit.fields.title}>{(p) => <input {...p} className="kit-input" value={form.title} autoFocus onChange={(e) => set({ title: e.target.value })} />}</Field>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Severity">{(p) => <select {...p} className="kit-select" value={form.severity} onChange={(e) => set({ severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>}</Field></div>
          <div className="kit-grow"><Field label="CVE status">{(p) => <select {...p} className="kit-select" value={form.cveStatus} onChange={(e) => set({ cveStatus: e.target.value })}><option value="unknown">Unknown</option><option value="not-applicable">Not applicable</option></select>}</Field></div>
        </div>
        <Field label="Severity rationale" optional>{(p) => <textarea {...p} className="kit-textarea" value={form.severityRationale} onChange={(e) => set({ severityRationale: e.target.value })} />}</Field>
        <Field label="Description" optional hint="What was observed. Describe evidence, not test steps.">{(p) => <textarea {...p} className="kit-textarea" value={form.description} onChange={(e) => set({ description: e.target.value })} />}</Field>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="CVE identifiers" optional error={submit.fields.CVE} hint="e.g. CVE-2099-10001">{(p) => <input {...p} className="kit-input kit-mono" value={form.cve} onChange={(e) => set({ cve: e.target.value })} />}</Field></div>
          <div className="kit-grow"><Field label="CWE identifiers" optional error={submit.fields.CWE} hint="e.g. CWE-200">{(p) => <input {...p} className="kit-input kit-mono" value={form.cwe} onChange={(e) => set({ cwe: e.target.value })} />}</Field></div>
        </div>
        <Field label="Impact" optional>{(p) => <textarea {...p} className="kit-textarea" value={form.impact} onChange={(e) => set({ impact: e.target.value })} />}</Field>
        <Field label="Recommendation" optional>{(p) => <textarea {...p} className="kit-textarea" value={form.recommendation} onChange={(e) => set({ recommendation: e.target.value })} />}</Field>
        <Field label="Limitations" optional>{(p) => <textarea {...p} className="kit-textarea" value={form.limitations} onChange={(e) => set({ limitations: e.target.value })} />}</Field>
      </div>
    </Dialog>
  );
}

function Advisories({ nodeId }: { nodeId: string }) {
  const graph = useEngage((s) => s.graph);
  const engagementId = useEngage((s) => s.engagementId)!;
  const canRecord = useApp((s) => s.permissions.includes("finding.write"));
  const node = nodeById(graph, nodeId);
  const [data, setData] = useState<AdvisoryResponse | null>(null);
  const [error, setError] = useState<unknown>(null);
  const submit = useSubmit();
  const load = () => { setError(null); api.advisories(engagementId, nodeId).then(setData, setError); };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [engagementId, nodeId, graph?.revision]);
  if (!node) return null;
  const record = (id: string, title: string, severity: Severity, cve: string[], cwe: string[], summary: string) => submit.run(async () => {
    const res = await api.recordFinding(engagementId, {
      subjectNodeId: nodeId, advisoryId: id, title, severity, cve, cwe, description: summary,
      severityRationale: "Severity as attributed by the advisory source. Not adjusted for this asset.",
      limitations: "Matched by product name only. Version applicability and configuration were not evaluated.",
    });
    await afterWrite();
    toast.ok(res.created ? "Recorded as a potential finding" : "This reference is already recorded");
  });
  return (
    <Dialog title="Advisory references" subtitle={`For ${node.label}`} width={680} onClose={close} footer={<Button onClick={close}>Close</Button>}>
      <div className="kit-stack">
        {error ? <ErrorBanner error={error} onRetry={load} /> : null}
        {submit.error ? <FormError error={submit.error} /> : null}
        {!data && !error ? <Loading /> : null}
        {data ? (
          <>
            <div className="kit-banner"><Icon name="info" /><span><strong>{data.source}.</strong> {data.note}</span></div>
            {data.references.length === 0 ? <p className="kit-secondary">No advisory references match the observed product.</p> : (
              <ul className="eg-activity">
                {data.references.map((a) => (
                  <li key={a.id}>
                    <div className="kit-row"><strong className="kit-grow kit-break">{a.title}</strong><SeverityChip severity={a.attributedSeverity} /></div>
                    <p className="kit-small kit-secondary kit-break">{a.summary}</p>
                    <p className="kit-small kit-muted kit-break"><span className="kit-mono">{a.id}</span> · published {formatDate(a.published)} · {[...a.cve, ...a.cwe].join(", ") || "no CVE/CWE listed"} · applies to: {a.appliesTo}</p>
                    <div className="kit-row-wrap">
                      {a.alreadyRecordedFindingId
                        ? <Chip tone="accent" icon="check">Recorded as a finding</Chip>
                        : <Button small icon="alert" busy={submit.busy} disabledReason={canRecord ? null : "Your role is not permitted to record findings."}
                            onClick={() => record(a.id, a.title, a.attributedSeverity, a.cve, a.cwe, a.summary)}>Record as potential finding</Button>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <p className="kit-small kit-muted">Recording a reference creates a potential finding with attributed severity. It does not test or confirm anything.</p>
          </>
        ) : null}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- remediation

function AssignRemediation({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "finding");
  const engagementId = useEngage((s) => s.engagementId)!;
  const f = found?.entity as Finding | undefined;
  const [form, setForm] = useState({ recommendation: f?.recommendation ?? "", owner: "", dueDate: "" });
  const submit = useSubmit();
  if (!f) return null;
  const save = () => submit.run(async () => {
    const res = await api.assignRemediation(engagementId, f.id, { recommendation: form.recommendation, owner: form.owner, dueDate: fromDateInput(form.dueDate) });
    await afterWrite();
    toast.ok("Remediation assigned");
    close();
    setTimeout(() => useEngage.getState().select([res.nodeId], { focus: true }), 350);
  });
  return (
    <Dialog title="Assign remediation" subtitle={f.title} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Assign" />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <Field label="Recommendation" error={submit.fields.Recommendation}>{(p) => <textarea {...p} className="kit-textarea" value={form.recommendation} autoFocus onChange={(e) => setForm({ ...form, recommendation: e.target.value })} />}</Field>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Owner" optional hint="Team or person responsible">{(p) => <input {...p} className="kit-input" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} />}</Field></div>
          <div className="kit-grow"><Field label="Due date" optional>{(p) => <input {...p} type="date" className="kit-input" value={form.dueDate} onChange={(e) => setForm({ ...form, dueDate: e.target.value })} />}</Field></div>
        </div>
      </div>
    </Dialog>
  );
}

function UpdateRemediation({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "remediation");
  const engagementId = useEngage((s) => s.engagementId)!;
  const r = found?.entity as Remediation | undefined;
  // Captured with the values, for the reason given in EditFinding: a live revision would let a
  // stale form overwrite another operator's change instead of reporting a conflict.
  const [baseline, setBaseline] = useState(() => r?.revision ?? 0);
  const [form, setForm] = useState({ status: r?.status ?? "open", owner: r?.owner ?? "", dueDate: toDateInput(r?.dueDate), outcome: r?.outcome ?? "", verification: r?.verification ?? "unverified", recommendation: r?.recommendation ?? "" });
  const submit = useSubmit();
  if (!r) return null;
  const set = (patch: Partial<typeof form>) => setForm((cur) => ({ ...cur, ...patch }));
  const reload = () => {
    setForm({ status: r.status, owner: r.owner ?? "", dueDate: toDateInput(r.dueDate), outcome: r.outcome,
              verification: r.verification, recommendation: r.recommendation });
    setBaseline(r.revision);
  };
  const save = () => submit.run(async () => {
    await api.updateRemediation(engagementId, r.id, { ...form, dueDate: fromDateInput(form.dueDate), expectedRevision: baseline });
    await afterWrite();
    toast.ok("Remediation updated");
    close();
  });
  return (
    <Dialog title="Update remediation" subtitle={r.recommendation} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Save changes" />}>
      <div className="kit-stack">
        <FormError error={submit.error} onReload={reload} />
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Status">{(p) => <select {...p} className="kit-select" value={form.status} onChange={(e) => set({ status: e.target.value as Remediation["status"] })}>{REMEDIATION_STATES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>}</Field></div>
          <div className="kit-grow"><Field label="Verification" error={submit.fields.verification}>{(p) => <select {...p} className="kit-select" value={form.verification} onChange={(e) => set({ verification: e.target.value as Remediation["verification"] })}>{VERIFICATION_STATES.map((s) => <option key={s} value={s}>{s === "verified-retest" ? "Verified by retest" : s === "claimed" ? "Fix claimed" : "Unverified"}</option>)}</select>}</Field></div>
        </div>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Owner" optional>{(p) => <input {...p} className="kit-input" value={form.owner} onChange={(e) => set({ owner: e.target.value })} />}</Field></div>
          <div className="kit-grow"><Field label="Due date" optional>{(p) => <input {...p} type="date" className="kit-input" value={form.dueDate} onChange={(e) => set({ dueDate: e.target.value })} />}</Field></div>
        </div>
        <Field label="Outcome" error={submit.fields.outcome} hint="Required to resolve. A verified retest additionally needs linked verification evidence.">
          {(p) => <textarea {...p} className="kit-textarea" value={form.outcome} onChange={(e) => set({ outcome: e.target.value })} />}
        </Field>
        <Field label="Recommendation">{(p) => <textarea {...p} className="kit-textarea" value={form.recommendation} onChange={(e) => set({ recommendation: e.target.value })} />}</Field>
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- evidence

function relationshipOptions(node: GraphNode): Array<{ value: string; label: string }> {
  if (node.entityKind === "remediation") return [{ value: "verified-by", label: "Verifies this remediation" }, { value: "describes", label: "Describes this remediation" }];
  const labels: Record<string, string> = { supports: "Supports", contradicts: "Contradicts", describes: "Describes" };
  return evidenceRelationshipsFor(node.entityKind).map((r) => ({ value: r, label: labels[r] ?? titleCase(r) }));
}

function AttachEvidence({ nodeId }: { nodeId: string }) {
  const graph = useEngage((s) => s.graph);
  const engagementId = useEngage((s) => s.engagementId)!;
  const maxBytes = useApp((s) => s.capabilities?.maxArtifactBytes ?? 2 * 1024 * 1024);
  const node = nodeById(graph, nodeId);
  const options = node ? relationshipOptions(node) : [];
  const [mode, setMode] = useState<"text" | "file">("text");
  const [form, setForm] = useState({ title: "", source: "", text: "", relationship: options[0]?.value ?? "describes", limitations: "" });
  const [file, setFile] = useState<{ name: string; type: string; base64: string; size: number } | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const submit = useSubmit();
  if (!node) return null;
  const set = (patch: Partial<typeof form>) => setForm((cur) => ({ ...cur, ...patch }));
  const pick = async (f: File | undefined) => {
    setFile(null); setFileError(null);
    if (!f) return;
    if (f.size > maxBytes) { setFileError(`The file is ${formatBytes(f.size)}; artifacts are limited to ${formatBytes(maxBytes)}.`); return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    setFile({ name: f.name, type: f.type, base64: btoa(binary), size: f.size });
    if (!form.title) set({ title: f.name });
  };
  const save = () => submit.run(async () => {
    const body = mode === "text"
      ? { title: form.title, source: form.source, limitations: form.limitations, contentText: form.text, mediaType: "text/plain", filename: `${form.title || "evidence"}.txt` }
      : { title: form.title, source: form.source, limitations: form.limitations, contentBase64: file!.base64, mediaType: file!.type, filename: file!.name };
    await api.addEvidence(engagementId, { ...body, links: [{ nodeId, relationship: form.relationship }] });
    await afterWrite();
    toast.ok("Evidence added and linked");
    close();
    useEngage.getState().select([nodeId], { tab: "evidence" });
  });
  return (
    <Dialog title={node.entityKind === "remediation" ? "Link verification evidence" : "Attach evidence"} subtitle={`To ${node.label}. The artifact is hashed (SHA-256) and preserved unchanged.`} width={620} onClose={close} busy={submit.busy}
      footer={<Footer busy={submit.busy} onSubmit={save} label="Add evidence" disabled={mode === "text" ? !form.text.trim() : !file} />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <Field label="Title" error={submit.fields.Title}>{(p) => <input {...p} className="kit-input" value={form.title} autoFocus onChange={(e) => set({ title: e.target.value })} />}</Field>
        <div className="kit-row" style={{ alignItems: "flex-start" }}>
          <div className="kit-grow"><Field label="Relationship">{(p) => <select {...p} className="kit-select" value={form.relationship} onChange={(e) => set({ relationship: e.target.value })}>{options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>}</Field></div>
          <div className="kit-grow"><Field label="Source description" error={submit.fields["Source description"]} hint="How and where it was obtained">{(p) => <input {...p} className="kit-input" value={form.source} onChange={(e) => set({ source: e.target.value })} />}</Field></div>
        </div>
        <div className="ws-seg" role="radiogroup" aria-label="Artifact input">
          <button type="button" role="radio" aria-checked={mode === "text"} className="ws-seg__btn" onClick={() => setMode("text")}>Paste text</button>
          <button type="button" role="radio" aria-checked={mode === "file"} className="ws-seg__btn" onClick={() => setMode("file")}>Upload file</button>
        </div>
        {mode === "text"
          ? <Field label="Artifact text" hint="Stored and shown as plain text. It is never interpreted as markup or instructions.">{(p) => <textarea {...p} className="kit-textarea kit-mono" style={{ minHeight: 140 }} value={form.text} onChange={(e) => set({ text: e.target.value })} />}</Field>
          : <Field label="Artifact file" error={fileError} hint={`Up to ${formatBytes(maxBytes)}. Text, JSON, XML, CSV, PNG and JPEG can be previewed; other types are stored and referenced by hash.`}>{(p) => <input {...p} type="file" className="kit-input" onChange={(e) => { void pick(e.target.files?.[0]); }} />}</Field>}
        <Field label="Limitations" optional>{(p) => <input {...p} className="kit-input" value={form.limitations} onChange={(e) => set({ limitations: e.target.value })} />}</Field>
      </div>
    </Dialog>
  );
}

function LinkEvidence({ nodeId }: { nodeId: string }) {
  const graph = useEngage((s) => s.graph);
  const engagementId = useEngage((s) => s.engagementId)!;
  const node = nodeById(graph, nodeId);
  const options = node ? relationshipOptions(node) : [];
  const [items, setItems] = useState<Array<{ evidence: Evidence; nodeId: string | null }> | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [evidenceId, setEvidenceId] = useState("");
  const [relationship, setRelationship] = useState(options[0]?.value ?? "describes");
  const submit = useSubmit();
  useEffect(() => { api.listEvidence(engagementId).then(setItems, setError); }, [engagementId]);
  if (!node) return null;
  const save = () => submit.run(async () => {
    await api.linkEvidence(engagementId, evidenceId, { nodeId, relationship });
    await afterWrite();
    toast.ok("Evidence linked");
    close();
    useEngage.getState().select([nodeId], { tab: "evidence" });
  });
  return (
    <Dialog title="Link existing evidence" subtitle={`To ${node.label}`} width={620} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Link evidence" disabled={!evidenceId} />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        {error ? <ErrorBanner error={error} /> : null}
        <Field label="Relationship">{(p) => <select {...p} className="kit-select" value={relationship} onChange={(e) => setRelationship(e.target.value)}>{options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>}</Field>
        <fieldset className="kit-fieldset">
          <legend>Evidence in this engagement</legend>
          {!items && !error ? <Loading /> : null}
          <div className="eg-choices" style={{ maxHeight: 300 }}>
            {(items ?? []).map(({ evidence }) => (
              <label key={evidence.id} className={`eg-choice ${evidenceId === evidence.id ? "is-selected" : ""}`}>
                <input type="radio" name="evidence" checked={evidenceId === evidence.id} onChange={() => setEvidenceId(evidence.id)} />
                <span className="kit-grow"><strong className="kit-break">{evidence.title}</strong>
                  <span className="kit-row-wrap" style={{ gap: 4, marginTop: 2 }}><EvidenceStateChips review={evidence.reviewState} redaction={evidence.redaction.state} available={evidence.available} /></span>
                  <span className="kit-small kit-muted" style={{ display: "block" }}>{evidence.source} · {formatDate(evidence.importedAt)}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
      </div>
    </Dialog>
  );
}

function RedactEvidence({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "evidence");
  const engagementId = useEngage((s) => s.engagementId)!;
  const ev = found?.entity as Evidence | undefined;
  const [state, setState] = useState<Evidence["redaction"]["state"]>(ev?.redaction.state === "none" ? "required" : ev?.redaction.state ?? "required");
  const [note, setNote] = useState(ev?.redaction.note ?? "");
  const [terms, setTerms] = useState("");
  const submit = useSubmit();
  if (!ev) return null;
  const save = () => submit.run(async () => {
    await api.updateEvidence(engagementId, ev.id, {
      redactionState: state, redactionNote: note, expectedRevision: ev.revision,
      ...(state === "redacted" ? { maskTerms: terms.split("\n").map((t) => t.trim()).filter(Boolean) } : {}),
    });
    await afterWrite();
    toast.ok(state === "redacted" ? "Redacted derivative created" : "Redaction state updated");
    close();
  });
  return (
    <Dialog title="Mark redaction" subtitle={ev.title} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Save" />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <fieldset className="kit-fieldset">
          <legend>Redaction state</legend>
          <div className="kit-stack-sm">
            <label className="kit-check"><input type="radio" name="redaction" checked={state === "none"} onChange={() => setState("none")} />No redaction needed</label>
            <label className="kit-check"><input type="radio" name="redaction" checked={state === "required"} onChange={() => setState("required")} />Redaction required — withhold content from reports until a derivative exists</label>
            <label className="kit-check"><input type="radio" name="redaction" checked={state === "redacted"} onChange={() => setState("redacted")} />Create a redacted derivative</label>
          </div>
        </fieldset>
        {state === "redacted" ? (
          <Field label="Text fragments to mask" error={submit.fields.maskTerms} hint="One fragment per line, exactly as it appears. Each occurrence is replaced with ████ in the derivative. The original artifact is kept unchanged and stays restricted to permitted roles.">
            {(p) => <textarea {...p} className="kit-textarea kit-mono" value={terms} onChange={(e) => setTerms(e.target.value)} placeholder="SYNTHETIC-SESSION-TOKEN-0000" />}
          </Field>
        ) : null}
        <Field label="Note" optional>{(p) => <input {...p} className="kit-input" value={note} onChange={(e) => setNote(e.target.value)} />}</Field>
      </div>
    </Dialog>
  );
}

function ReviewEvidence({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "evidence");
  const engagementId = useEngage((s) => s.engagementId)!;
  const ev = found?.entity as Evidence | undefined;
  const [state, setState] = useState(ev?.reviewState ?? "unreviewed");
  const submit = useSubmit();
  if (!ev) return null;
  const save = () => submit.run(async () => {
    await api.updateEvidence(engagementId, ev.id, { reviewState: state, expectedRevision: ev.revision });
    await afterWrite();
    toast.ok("Evidence review recorded");
    close();
  });
  return (
    <Dialog title="Review evidence for release" subtitle={ev.title} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Record review" />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <fieldset className="kit-fieldset">
          <legend>Review state</legend>
          <div className="kit-stack-sm">
            <label className="kit-check"><input type="radio" name="review" checked={state === "unreviewed"} onChange={() => setState("unreviewed")} />Unreviewed — referenced in reports by title and hash only</label>
            <label className="kit-check"><input type="radio" name="review" checked={state === "approved"} onChange={() => setState("approved")} />Approved — an excerpt may appear in reports (the redacted derivative, if one exists)</label>
            <label className="kit-check"><input type="radio" name="review" checked={state === "restricted"} onChange={() => setState("restricted")} />Restricted — the original is limited to reviewers and administrators</label>
          </div>
        </fieldset>
        {ev.redaction.state === "required" ? <div className="kit-banner kit-banner--warn"><Icon name="alert" /><span>Redaction is marked as required. Even when approved, content stays out of reports until a redacted derivative exists.</span></div> : null}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- Metasploit modules

/**
 * Lists the Metasploit modules that mention this technology, and runs one on request.
 *
 * Recording a module creates a potential finding from a reference. Running one is a different
 * act: the operator names a single module, and the server re-checks the target against the
 * engagement's scope before anything reaches Metasploit. A session that opens is a proof of
 * concept; a module that opens none is recorded as an attempt, not a weakness.
 */
function Modules({ nodeId }: { nodeId: string }) {
  const graph = useEngage((s) => s.graph);
  const engagementId = useEngage((s) => s.engagementId)!;
  const capabilities = useApp((s) => s.capabilities);
  const canRecord = useApp((s) => s.permissions.includes("finding.write"));
  const canRun = useApp((s) => s.permissions.includes("module.run"));
  const node = nodeById(graph, nodeId);
  const [data, setData] = useState<ModuleResponse | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [run, setRun] = useState<ModuleRunJob | null>(null);
  const [confirming, setConfirming] = useState<ModuleCandidate | null>(null);
  const submit = useSubmit();
  const load = () => { setError(null); api.modules(engagementId, nodeId).then(setData, setError); };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [engagementId, nodeId, graph?.revision]);
  const runnable = (capabilities?.execution.length ?? 0) > 0;

  // Poll while the module is running: Metasploit finishes on the server, not in this dialog.
  useEffect(() => {
    if (!run || run.status !== "running") return;
    const t = setInterval(() => {
      api.moduleRun(engagementId, run.id).then((next) => {
        setRun(next);
        if (next.status === "complete") void afterWrite();
      }, () => { /* the next poll retries */ });
    }, 1500);
    return () => clearInterval(t);
  }, [run, engagementId]);

  if (!node) return null;
  const record = (c: ModuleCandidate) => submit.run(async () => {
    const res = await api.recordFinding(engagementId, {
      subjectNodeId: nodeId, modulePath: c.path,
      title: `${c.name} — module reference for ${data?.product ?? "this product"}`,
      severity: "unknown",
      description: `Metasploit module \`${c.path}\` mentions this product in its name or description.`,
      severityRationale: "No severity is attributed: a module reference is not a finding.",
      limitations: c.versionConfirmed
        ? "The discovered version text appears in the module. That is a reference, not a test: the module was not run and the target was not probed for this weakness."
        : "Matched on product name only. The discovered version does not appear in the module, so applicability is unknown.",
    });
    await afterWrite();
    load();
    toast.ok(res.created ? "Recorded as a potential finding" : "This module is already recorded");
  });
  const start = (c: ModuleCandidate) => {
    setConfirming(null);
    void submit.run(async () => {
      const started = await api.startModuleRun(engagementId, { nodeId, modulePath: c.path });
      setRun(started);
      toast.ok(`Running ${c.path}`);
    });
  };
  const running = run?.status === "running";
  return (
    <Dialog title="Metasploit modules" subtitle={`For ${node.label}`} width={720} onClose={close} footer={<Button onClick={close}>Close</Button>}>
      <div className="kit-stack">
        {error ? <ErrorBanner error={error} onRetry={load} /> : null}
        {submit.error ? <FormError error={submit.error} /> : null}
        {!data && !error ? <Loading /> : null}
        {data ? (
          <>
            <div className="kit-banner"><Icon name="info" /><span><strong>{data.source}.</strong> {data.note}</span></div>
            {run ? (
              <div className="kit-stack-sm" role="status" aria-live="polite">
                <div className="kit-row">
                  <span className="kit-grow kit-break">{run.stage} <span className="kit-mono kit-small">{run.modulePath}</span></span>
                  <Chip tone={run.status === "complete" ? (run.outcome === "session-opened" ? "danger" : "resolved") : run.status === "failed" || run.status === "interrupted" ? "danger" : "warn"}>{titleCase(run.status)}</Chip>
                </div>
                {running ? <p className="kit-small kit-muted">Against {run.identifier}:{run.port}/{run.transport}. A launch can take a few minutes.</p> : null}
                {run.status === "failed" || run.status === "interrupted" ? <div className="kit-banner kit-banner--error"><Icon name="alert" /><span>{run.error?.message ?? "The module run failed."}</span></div> : null}
                {run.status === "complete" && run.outcome === "session-opened"
                  ? <div className="kit-banner kit-banner--error"><Icon name="alert" /><span>A session opened. It is recorded as a critical finding and the run as evidence.</span></div> : null}
                {run.status === "complete" && run.outcome === "no-session"
                  ? <div className="kit-banner kit-banner--warn"><Icon name="info" /><span>{run.detail || "The module ran and opened no session."} That is recorded as an attempt, not a weakness.</span></div> : null}
                {run.commands.length > 0 ? (
                  <details className="eg-transcript">
                    <summary>Executed commands and Metasploit output</summary>
                    <p className="kit-small kit-muted">Recorded verbatim as evidence on {node.label}.</p>
                    <pre className="eg-transcript__body kit-mono">{run.commands.join("\n")}</pre>
                    {run.log ? <pre className="eg-transcript__body kit-mono">{run.log}</pre> : <p className="kit-small kit-muted">Metasploit output was not captured for this run.</p>}
                  </details>
                ) : null}
              </div>
            ) : null}
            {data.candidates.length === 0 ? <p className="kit-secondary">{data.product ? `No module in the local index mentions “${data.product}”.` : "No product has been observed for this entity."}</p> : (
              <ul className="eg-activity">
                {data.candidates.map((c) => (
                  <li key={c.path}>
                    <div className="kit-row">
                      <strong className="kit-grow kit-break">{c.name}</strong>
                      {c.versionConfirmed ? <Chip tone="warn" icon="check">Version confirmed</Chip> : <Chip>Name match</Chip>}
                    </div>
                    <p className="kit-small kit-muted kit-break"><span className="kit-mono">{c.path}</span> · {c.type} · relevance {c.relevance.toFixed(2)}</p>
                    {confirming?.path === c.path ? (
                      <div className="kit-banner kit-banner--warn">
                        <Icon name="alert" />
                        <span className="kit-grow">Run <span className="kit-mono">{c.path}</span> against {node.label}? This launches Metasploit against a real target and may change it. Authorization is yours, not the ranking&apos;s.</span>
                        <Button small variant="danger" busy={submit.busy} onClick={() => start(c)}>Authorize and run</Button>
                        <Button small onClick={() => setConfirming(null)} disabled={submit.busy}>Cancel</Button>
                      </div>
                    ) : (
                      <div className="kit-row-wrap">
                        {c.alreadyRecordedFindingId
                          ? <Chip tone="accent" icon="check">Recorded as a finding</Chip>
                          : <Button small icon="alert" busy={submit.busy} disabledReason={canRecord ? null : "Your role is not permitted to record findings."}
                              onClick={() => record(c)}>Record as potential finding</Button>}
                        {runnable ? (
                          <Button small icon="crosshair" disabledReason={
                            running ? "A module is already running for this technology."
                              : !canRun ? "Your role is not permitted to run modules."
                                : null} onClick={() => setConfirming(c)}>Run this module</Button>
                        ) : null}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
            <p className="kit-small kit-muted">“Version confirmed” means the discovered version text appears in the module. Recording one is a reference, not proof the target is exploitable. Running one is your authorization: the server confirms the target is a usable address (never a hostname) before it launches, and only a session that opens counts as proof.</p>
          </>
        ) : null}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- observation / discovery

function Relevance({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "observation");
  const engagementId = useEngage((s) => s.engagementId)!;
  const o = found?.entity as Observation | undefined;
  const [relevance, setRelevance] = useState(o?.relevance ?? "unreviewed");
  const submit = useSubmit();
  if (!o) return null;
  const save = () => submit.run(async () => {
    await api.updateObservation(engagementId, o.id, { relevance, expectedRevision: o.revision });
    await afterWrite();
    toast.ok("Relevance recorded");
    close();
  });
  return (
    <Dialog title="Mark relevance" subtitle={o.title} onClose={close} busy={submit.busy} footer={<Footer busy={submit.busy} onSubmit={save} label="Save" />}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <fieldset className="kit-fieldset">
          <legend>Relevance to the assessment</legend>
          <div className="kit-stack-sm">{RELEVANCE_STATES.map((r) => <label key={r} className="kit-check"><input type="radio" name="relevance" checked={relevance === r} onChange={() => setRelevance(r)} />{titleCase(r)}</label>)}</div>
        </fieldset>
        <p className="kit-small kit-muted">Only the review flag changes. The recorded value and its source artifact stay as imported.</p>
      </div>
    </Dialog>
  );
}

function Discovery({ nodeId }: { nodeId: string }) {
  const graph = useEngage((s) => s.graph);
  const engagementId = useEngage((s) => s.engagementId)!;
  const capabilities = useApp((s) => s.capabilities);
  const node = nodeById(graph, nodeId);
  const operation = capabilities?.discovery?.[0];
  const config = operation?.configurable?.topPorts;
  const [topPorts, setTopPorts] = useState(String(config?.default ?? 300));
  const [udp, setUdp] = useState(false);
  const [ipv6, setIpv6] = useState(false);
  const [job, setJob] = useState<DiscoveryJob | null>(null);
  const submit = useSubmit();
  if (!node) return null;

  const parsedPorts = Number(topPorts);
  const portError = !Number.isInteger(parsedPorts) ? "Enter a whole number of ports."
    : parsedPorts < (config?.min ?? 1) || parsedPorts > (config?.max ?? 8367)
      ? `Choose between ${config?.min ?? 1} and ${config?.max ?? 8367} ports.` : null;

  const start = () => {
    if (portError) return;
    void submit.run(async () => {
      const started = await api.startDiscovery(engagementId, {
        operationId: operation?.id ?? "nmap-service-discovery", nodeId, topPorts: parsedPorts, udp, ipv6,
      });
      useEngage.getState().upsertDiscovery(started);
      setJob(started);
      toast.ok("Discovery started");
    });
  };

  // Poll while the run is going: it completes on the server, not in this dialog.
  useEffect(() => {
    if (!job || job.status !== "running") return;
    const t = setInterval(() => {
      api.discovery(engagementId, job.id).then((next) => {
        useEngage.getState().upsertDiscovery(next);
        setJob(next);
        if (next.status === "complete") void afterWrite();
      }, () => { /* the next poll retries */ });
    }, 1500);
    return () => clearInterval(t);
  }, [job, engagementId]);

  if (!operation) {
    return (
      <Dialog title="Start discovery" subtitle={`Target ${node.label}`} onClose={close} footer={<Button onClick={close}>Close</Button>}>
        <div className="kit-banner kit-banner--warn"><Icon name="info" /><span>{capabilities?.discoveryUnavailableReason ?? "No approved discovery operation is available."}</span></div>
      </Dialog>
    );
  }

  const running = job?.status === "running";
  const cancel = () => submit.run(async () => {
    const next = await api.cancelDiscovery(engagementId, job!.id);
    useEngage.getState().upsertDiscovery(next); setJob(next);
  });
  return (
    <Dialog title="Start discovery" subtitle={`Target ${node.label} · ${operation.name}`} onClose={close} busy={submit.busy}
      footer={job ? <><Button onClick={close}>Close</Button>{running ? <Button variant="danger" busy={submit.busy} onClick={cancel}>Cancel scan</Button> : null}{job.status === "failed" || job.status === "interrupted" || job.status === "canceled" ? <Button variant="primary" icon="refresh" busy={submit.busy} onClick={start}>Retry</Button> : null}</>
        : <><Button onClick={close} disabled={submit.busy}>Cancel</Button><Button variant="primary" icon="crosshair" busy={submit.busy} disabledReason={portError} onClick={start}>Start discovery</Button></>}>
      <div className="kit-stack">
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        <div className="kit-banner"><Icon name="info" /><span>{operation.description}</span></div>
        {!job ? (
          <>
            <Field label="Ports to probe" error={portError} hint={`The most common ${parsedPorts || 0} TCP ports. Between ${config?.min ?? 1} and ${config?.max ?? 8367}.`}>
              {(p) => <input {...p} type="number" min={config?.min ?? 1} max={config?.max ?? 8367} className="kit-input" value={topPorts} onChange={(e) => setTopPorts(e.target.value)} />}
            </Field>
            <label className="kit-check"><input type="checkbox" checked={udp} onChange={(e) => setUdp(e.target.checked)} />Also scan UDP</label>
            <label className="kit-check"><input type="checkbox" checked={ipv6} onChange={(e) => setIpv6(e.target.checked)} />Allow this IPv6 target</label>
            <p className="kit-small kit-muted">This runs nmap against the target: open ports first, then version detection and the discovery script category. Nothing is exploited. Results are imported into this engagement and appear on the graph.</p>
          </>
        ) : (
          <div className="kit-stack-sm" role="status" aria-live="polite">
            <div className="kit-row"><span className="kit-grow">{job.stage}</span><Chip tone={job.status === "complete" ? "resolved" : job.status === "failed" || job.status === "interrupted" || job.status === "canceled" ? "danger" : "warn"}>{titleCase(job.status)}</Chip></div>
            {running ? <p className="kit-small kit-muted">Scanning {job.identifier}. This can take a minute on a large port range.</p> : null}
            {job.status === "failed" || job.status === "interrupted" || job.status === "canceled" ? <div className="kit-banner kit-banner--error"><Icon name="alert" /><span>{job.error?.message ?? "The discovery run failed."}</span></div> : null}
            {job.status === "complete" ? <div className="kit-banner kit-banner--ok"><Icon name="check" /><span>Discovery finished and its results were imported into this engagement.</span></div> : null}
          </div>
        )}
      </div>
    </Dialog>
  );
}

function RemoveTarget({ nodeId }: { nodeId: string }) {
  const found = useNode(nodeId, "asset");
  const engagementId = useEngage((s) => s.engagementId)!;
  const submit = useSubmit();
  if (!found) return null;
  const { node, entity } = found;
  const remove = () => submit.run(async () => {
    await api.removeTarget(engagementId, node.id);
    await afterWrite();
    await useApp.getState().refreshEngagements();
    useEngage.getState().select([], {});
    toast.ok(`Removed target ${entity.identifier}`);
    close();
  });
  return (
    <Dialog title="Remove target" subtitle={entity.identifier} onClose={close} busy={submit.busy}
      footer={<><Button onClick={close} disabled={submit.busy}>Cancel</Button><Button variant="primary" busy={submit.busy} onClick={remove}>Remove target</Button></>}>
      <div className="kit-stack">
        <FormError error={submit.error} />
        <p>This deletes <strong className="kit-mono">{entity.identifier}</strong> and every service, technology, endpoint, observation and finding recorded beneath it on the graph.</p>
      </div>
    </Dialog>
  );
}

export function ActionDialog({ type, nodeId }: { type: string; nodeId: string }) {
  switch (type) {
    case "review-finding": return <ReviewFinding nodeId={nodeId} />;
    case "edit-finding": return <EditFinding nodeId={nodeId} />;
    case "record-finding": return <RecordFinding nodeId={nodeId} />;
    case "advisories": return <Advisories nodeId={nodeId} />;
    case "modules": return <Modules nodeId={nodeId} />;
    case "assign-remediation": return <AssignRemediation nodeId={nodeId} />;
    case "update-remediation": return <UpdateRemediation nodeId={nodeId} />;
    case "attach-evidence": return <AttachEvidence nodeId={nodeId} />;
    case "link-evidence": return <LinkEvidence nodeId={nodeId} />;
    case "redact-evidence": return <RedactEvidence nodeId={nodeId} />;
    case "review-evidence": return <ReviewEvidence nodeId={nodeId} />;
    case "relevance": return <Relevance nodeId={nodeId} />;
    case "discovery": return <Discovery nodeId={nodeId} />;
    case "remove-target": return <RemoveTarget nodeId={nodeId} />;
    default: return null;
  }
}
