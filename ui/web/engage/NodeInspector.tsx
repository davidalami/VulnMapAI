// Right-hand inspector: Overview, Details, Evidence, Actions, History, Notes.
// Reading a node only queries the engagement store; it never contacts an asset.

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import type { Entity, Evidence, GraphNode, NodeDetail, Note, ScanDetails } from "../../shared/contracts.ts";
import { api, saveBlob, type EvidenceContent, type VerifyResult } from "../api.ts";
import { useApp } from "../app-store.ts";
import { formatBytes, formatDate, formatDateTime, formatRelative, plural, shortHash, titleCase } from "../format.ts";
import { Icon, KIND_ICON, SEVERITY_ICON } from "../icons.tsx";
import {
  Button, Chip, cx, DispositionChip, EmptyState, ErrorBanner, EvidenceStateChips, IconButton, Loading, RemediationChip,
  SeverityChip, Tabs, toast, useSubmit, ValidationChip, VerificationChip,
} from "../ui.tsx";
import { actionsFor, contextFor, GROUP_ORDER } from "./action-registry.ts";
import { chatKey, useChat, type ChatTurn } from "./chat-store.ts";
import type { ChatPending } from "../api.ts";
import { afterWrite, assetScanningFor, nodeById, useEngage, type InspectorTab } from "./engage-store.ts";
import { KIND_LABEL, kindCounts, KIND_PLURAL, presentNode } from "./entity-presenters.ts";
import { useGraphView } from "./graph-view-store.ts";
import { isCanvasKind } from "./graph-model.ts";

const TABS: Array<{ id: InspectorTab; label: string }> = [
  { id: "overview", label: "Overview" }, { id: "details", label: "Details" }, { id: "evidence", label: "Evidence" },
  { id: "actions", label: "Actions" }, { id: "history", label: "History" }, { id: "notes", label: "Notes" },
  { id: "chat", label: "Chat" },
];

/** Load node detail for the selected node; refetch when the committed revision changes. */
function useNodeDetail(nodeId: string | null) {
  const engagementId = useEngage((s) => s.engagementId);
  const revision = useEngage((s) => s.graph?.revision ?? 0);
  const epoch = useEngage((s) => s.detailEpoch);
  const [state, setState] = useState<{ detail: NodeDetail | null; error: unknown; loading: boolean }>({ detail: null, error: null, loading: false });
  const seq = useRef(0);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!engagementId || !nodeId) { setState({ detail: null, error: null, loading: false }); return; }
    const mine = ++seq.current;
    // Keep showing the previous detail while the new one loads.
    setState((s) => ({ detail: s.detail?.node.id === nodeId ? s.detail : null, error: null, loading: true }));
    api.node(engagementId, nodeId).then(
      (detail) => { if (mine === seq.current) setState({ detail, error: null, loading: false }); },
      (error) => { if (mine === seq.current) setState((s) => ({ detail: s.detail, error, loading: false })); },
    );
  }, [engagementId, nodeId, revision, epoch, retry]);
  return { ...state, reload: () => setRetry((n) => n + 1) };
}

function Rows({ rows }: { rows: Array<[string, ReactNode]> }) {
  return (
    <dl className="kit-dl">
      {rows.map(([k, v]) => (<div key={k} style={{ display: "contents" }}><dt>{k}</dt><dd>{v === null || v === undefined || v === "" ? <span className="kit-muted">Unknown</span> : v}</dd></div>))}
    </dl>
  );
}

const mono = (text: string) => <span className="kit-mono kit-break">{text}</span>;
const list = (items: string[], empty: string) => (items.length ? items.join(", ") : <span className="kit-muted">{empty}</span>);

function assetLastObserved(e: Extract<Entity, { kind: "asset" }>, scanning: boolean): ReactNode {
  if (scanning) return <span className="kit-muted">Scanning..</span>;
  return e.lastObservedAt ? formatDateTime(e.lastObservedAt) : <span className="kit-muted">No results yet</span>;
}

function summaryRows(e: Entity, assetScanning = false): Array<[string, ReactNode]> {
  switch (e.kind) {
    case "asset": return [["Identifier", mono(e.identifier)], ["Type", e.identifierType.toUpperCase()], ["Scope entry", e.scopeEntry ? mono(e.scopeEntry) : <Chip tone="danger" icon="alert">Not in scope</Chip>], ["Added", e.addedVia === "import" ? "By an import" : "By an operator"], ["Last observed", assetLastObserved(e, assetScanning)]];
    case "service": return [["Port", `${e.port}/${e.transport.toUpperCase()}`], ["Service", e.name], ["Product", e.product], ["Version", e.version], ["Confidence", titleCase(e.confidence)], ["First seen", formatDateTime(e.firstSeen)], ["Last seen", formatDateTime(e.lastSeen)]];
    case "technology": return [["Name", e.name], ["Observed version", e.version], ["Confidence", titleCase(e.confidence)], ["Source", e.source], ["First seen", formatDateTime(e.firstSeen)], ["Last seen", formatDateTime(e.lastSeen)]];
    case "endpoint": return [["Method", e.method], ["Path", mono(e.path)], ["Status", e.statusCode === null ? null : `HTTP ${e.statusCode}`], ["Length", e.contentLength === null ? null : formatBytes(e.contentLength)], ["Source", e.source], ["Last seen", formatDateTime(e.lastSeen)]];
    case "observation": return [["Type", e.obsKind], ["Observed", formatDateTime(e.observedAt)], ["Status", titleCase(e.status)], ["Relevance", titleCase(e.relevance)], ["Source tool", e.tool]];
    case "finding": return [
      ["Severity", <SeverityChip key="s" severity={e.severity} />], ["Validation", <ValidationChip key="v" state={e.validation} />],
      ["Remediation", <RemediationChip key="r" state={e.remediationStatus} />],
      ["Disposition", e.disposition === "active" ? "Active" : <DispositionChip key="d" state={e.disposition} />],
      ["Owner", e.owner ?? <span className="kit-muted">Not assigned</span>], ["Due", e.dueDate ? formatDate(e.dueDate) : <span className="kit-muted">No due date</span>],
      ["First seen", formatDateTime(e.firstSeen)], ["Last seen", formatDateTime(e.lastSeen)],
    ];
    case "evidence": return [["Type", e.mediaType], ["Size", formatBytes(e.byteSize)], ["SHA-256", mono(e.contentHash)], ["Source", e.source], ["Imported", `${formatDateTime(e.importedAt)} by ${e.importerName}`], ["State", <span key="s" className="kit-row-wrap" style={{ gap: 4 }}><EvidenceStateChips review={e.reviewState} redaction={e.redaction.state} available={e.available} /></span>]];
    case "remediation": return [["Status", <RemediationChip key="s" state={e.status} />], ["Owner", e.owner ?? <span className="kit-muted">Not assigned</span>], ["Due", e.dueDate ? formatDate(e.dueDate) : <span className="kit-muted">No due date</span>], ["Verification", <VerificationChip key="v" state={e.verification} />], ["Resolved", e.resolvedAt ? formatDateTime(e.resolvedAt) : <span className="kit-muted">Not resolved</span>]];
  }
}

function Section({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="eg-insp__section">
      <div className="kit-row"><h4 className="kit-grow">{title}</h4>{aside}</div>
      {children}
    </section>
  );
}

function Text({ value, empty = "Not recorded" }: { value: string; empty?: string }) {
  return value ? <p className="kit-break" style={{ whiteSpace: "pre-wrap" }}>{value}</p> : <p className="kit-muted">{empty}</p>;
}

// ---------------------------------------------------------------- overview / details

/** One scan record, rendered as a labelled card. The record itself is immutable. */
function ScanCard({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <li className="eg-scan__item">
      <div className="kit-row kit-row-wrap">
        <strong className="kit-grow kit-break">{title}</strong>
        {aside}
      </div>
      {children}
    </li>
  );
}

/** Collapsible raw output, so a long NSE script does not push the rest of the tab away. */
function ScriptOutput({ script, output }: { script: string; output: string }) {
  return (
    <details className="eg-scan__script">
      <summary>
        <span className="kit-mono">{script}</span>
        <span className="kit-small kit-muted">{output.split("\n").length} line{output.split("\n").length === 1 ? "" : "s"}</span>
      </summary>
      <pre className="kit-pre kit-break" tabIndex={0} aria-label={`Output of ${script}`}>{output}</pre>
    </details>
  );
}

function scanRowCount(scan: ScanDetails): number {
  return (scan.coverage ? 1 : 0) + scan.advisory.length + scan.advisoryNotes.length
    + scan.detection.length + scan.nse.length + scan.candidates.length + scan.findings.length
    + (scan.discovered ? 1 : 0) + (scan.nextStep ? 1 : 0);
}

/**
 * The scan records that belong to this node, after Linked entities.
 *
 * These are attributes of the node, not branches of the graph: coverage is the target's, the
 * advisory lookup and detection are the service's, and the product's findings, NSE output,
 * module candidates and suggested next step are the technology's. Nothing here is a finding of
 * the node itself — a matched advisory stays potential until a reviewer decides otherwise.
 */
function ScanSections({ detail }: { detail: NodeDetail }) {
  const scan = detail.scan;
  if (!scan || scanRowCount(scan) === 0) return null;
  const open = (nodeId: string | null) => { if (nodeId) useEngage.getState().select([nodeId], { focus: true }); };
  return (
    <>
      {scan.coverage ? (
        <Section title="Scan coverage">
          <Rows rows={[
            ["Requested", scan.coverage.portsRequested === null ? null : `${scan.coverage.portsRequested.toLocaleString()} ports`],
            ["Open", scan.coverage.portsOpen.length ? scan.coverage.portsOpen.join(", ") : <span className="kit-muted">None</span>],
            ["OS match", scan.coverage.osMatch],
            ["Observed", scan.coverage.observedAt ? formatDateTime(scan.coverage.observedAt) : null],
          ]} />
          {scan.coverage.summary ? <p className="kit-small kit-secondary kit-break">{scan.coverage.summary}</p> : null}
          <p className="kit-small kit-muted">Coverage records what was probed and what answered. A port that did not answer is unknown, not closed for assessment purposes.</p>
        </Section>
      ) : null}

      {scan.detection.length ? (
        <Section title="Detection">
          <ul className="eg-scan">
            {scan.detection.map((row, i) => (
              <ScanCard key={`${row.nodeId ?? row.title}-${i}`} title={row.title}
                aside={row.observedAt ? <span className="kit-small kit-muted">{formatDateTime(row.observedAt)}</span> : null}>
                <p className="kit-small kit-mono kit-break">
                  {Object.entries(row.value).filter(([, v]) => v !== null && v !== "").map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("|") : String(v)}`).join("  ")}
                </p>
              </ScanCard>
            ))}
          </ul>
        </Section>
      ) : null}

      {scan.advisory.length ? (
        <Section title="Advisory lookup and ranking">
          <ul className="eg-scan">
            {scan.advisory.map((row, i) => (
              <ScanCard key={`${row.nodeId ?? "lookup"}-${i}`} title="Advisory lookup"
                aside={row.observedAt ? <span className="kit-small kit-muted">{formatDateTime(row.observedAt)}</span> : null}>
                <Rows rows={[
                  ["Lookup", row.lookup ? titleCase(row.lookup) : null],
                  ["Ranking", row.ranking && row.ranking !== "none" ? titleCase(row.ranking) : <span className="kit-muted">{row.ranking === "none" ? "Not ranked" : "Unknown"}</span>],
                ]} />
                {row.reason ? <p className="kit-small kit-secondary kit-break">{row.reason}</p> : null}
              </ScanCard>
            ))}
          </ul>
          {scan.advisoryNotes.map((note, i) => note.note ? (
            <div key={i} className="kit-banner kit-banner--warn" role="note">
              <Icon name="info" /><span className="kit-break">{note.note}</span>
            </div>
          ) : null)}
          <p className="kit-small kit-muted">A match is version correlation. It is not proof that this asset is affected.</p>
        </Section>
      ) : null}

      {scan.findings.length ? (
        <Section title={`Matched advisories and CVEs (${scan.findings.length})`}>
          <ul className="eg-scan">
            {scan.findings.map((row) => (
              <li key={row.findingId} className="eg-scan__item">
                <button type="button" className="eg-scan__link" disabled={!row.nodeId} onClick={() => open(row.nodeId)}>
                  <Icon name={SEVERITY_ICON[row.severity]} size={14} />
                  <span className="kit-grow kit-break">{row.title}</span>
                  <span className="eg-scan__meta">{titleCase(row.severity)} · {titleCase(row.validation)}</span>
                </button>
                {row.cve.length ? <p className="kit-small kit-mono kit-break">{row.cve.join(", ")}</p> : null}
              </li>
            ))}
          </ul>
          <p className="kit-small kit-muted">Each is a finding in its own right, kept under this node because it was matched to this product. Opening one shows its review, remediation and evidence.</p>
        </Section>
      ) : null}

      {scan.candidates.length ? (
        <Section title={`Metasploit candidates (${scan.candidates.length})`}>
          <ul className="eg-scan">
            {scan.candidates.map((row, i) => (
              <ScanCard key={`${row.path ?? "poc"}-${i}`} title={row.path ?? "A module returned a session"}
                aside={row.versionConfirmed ? <Chip tone="accent">Version-confirmed</Chip> : null}>
                {row.relevance !== null ? <p className="kit-small kit-secondary">Relevance {row.relevance.toFixed(2)}</p> : null}
                {row.session ? <p className="kit-small kit-break">{row.session}</p> : null}
              </ScanCard>
            ))}
          </ul>
          <p className="kit-small kit-muted">A high rank does not authorize execution. Running one is a separate, operator-initiated action.</p>
        </Section>
      ) : null}

      {scan.nse.length ? (
        <Section title={`NSE results (${scan.nse.length})`}>
          <ul className="eg-scan">
            {scan.nse.map((row, i) => (
              <li key={`${row.script}-${i}`} className="eg-scan__item">
                <ScriptOutput script={row.script} output={row.output} />
              </li>
            ))}
          </ul>
          <p className="kit-small kit-muted">Raw nmap script output, shown as inert text and never rendered as markup.</p>
        </Section>
      ) : null}

      {scan.discovered ? (
        <Section title="What the scan discovered"><Text value={scan.discovered} /></Section>
      ) : null}

      {scan.nextStep ? (
        <Section title="Suggested next step">
          <div className="kit-md kit-break"><Markdown remarkPlugins={[remarkGfm]}>{scan.nextStep}</Markdown></div>
          <p className="kit-small kit-muted">A suggestion derived from the record above. It is not a finding and nothing was run to produce it.</p>
        </Section>
      ) : null}
    </>
  );
}

function OverviewTab({ detail }: { detail: NodeDetail }) {
  const e = detail.node.entity;
  const discoveries = useEngage((s) => s.discoveries);
  const scans = useEngage((s) => s.scans);
  const assetScanning = assetScanningFor(detail.node.id, discoveries, scans);
  // Linked entities names the structural neighbours only. Observations and findings are attributes
  // of this node: they appear in the sections below, not as peers in this list.
  const linkedCanvas = detail.linked.filter((l) => isCanvasKind(l.entityKind));
  const hiddenLinks = detail.linked.length - linkedCanvas.length;
  return (
    <>
      <Section title="Summary"><Rows rows={summaryRows(e, assetScanning)} /></Section>
      {e.kind === "finding" ? (
        <Section title="Validation rationale">
          <Text value={e.validationRationale} />
          {e.validation !== "confirmed" ? <p className="kit-small kit-muted" style={{ marginTop: 6 }}>Severity describes potential impact. It does not mean the weakness has been confirmed on this asset.</p> : null}
        </Section>
      ) : null}
      {e.kind === "remediation" ? <Section title="Recommendation"><Text value={e.recommendation} /></Section> : null}
      {e.kind === "asset" && detail.scope ? (
        <Section title="Scope association">
          {detail.scope.entry
            ? <p>In scope — matches permitted-asset entry {mono(detail.scope.entry)}.</p>
            : <p className="kit-muted">Not listed under a permitted-asset entry yet. Adding the target or running approved discovery records it here.</p>}
          <p className="kit-small kit-muted" style={{ marginTop: 6 }}>Permitted assets: {detail.scope.permitted.join(", ")}</p>
        </Section>
      ) : null}
      <Section title={`Linked entities (${linkedCanvas.length})`}>
        {linkedCanvas.length === 0 ? <p className="kit-muted">No relationships recorded.</p> : (
          <ul className="eg-linked">
            {linkedCanvas.map((l) => (
              <li key={`${l.nodeId}-${l.relationship}-${l.direction}`}>
                <button type="button" className="eg-linked__item" onClick={() => useEngage.getState().select([l.nodeId], { focus: true })}>
                  <Icon name={KIND_ICON[l.entityKind]} size={14} />
                  <span className="kit-grow kit-ellipsis">{l.label}</span>
                  <span className="eg-linked__rel">{l.direction === "out" ? `${titleCase(l.relationship)} →` : `← ${titleCase(l.relationship)}`}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {hiddenLinks > 0 ? (
          <p className="kit-small kit-muted">
            {plural(hiddenLinks, "record")} observed here {hiddenLinks === 1 ? "is" : "are"} shown in the sections below, not as a link.
          </p>
        ) : null}
      </Section>
      <ScanSections detail={detail} />
    </>
  );
}

function DetailsTab({ detail }: { detail: NodeDetail }) {
  const discoveries = useEngage((s) => s.discoveries);
  const scans = useEngage((s) => s.scans);
  const assetScanning = assetScanningFor(detail.node.id, discoveries, scans);
  const e = detail.node.entity;
  const users = useApp((s) => s.users);
  const name = (id: string) => users.find((u) => u.id === id)?.name ?? id;
  return (
    <>
      {e.kind === "finding" ? (
        <>
          <Section title="Description"><Text value={e.description} /></Section>
          <Section title="Impact"><Text value={e.impact} /></Section>
          <Section title="Recommendation"><Text value={e.recommendation} /></Section>
          <Section title="Severity rationale">
            <Text value={e.severityRationale} />
            <p className="kit-small kit-muted" style={{ marginTop: 6 }}>Source: {e.severitySource || "not recorded"}</p>
          </Section>
          <Section title="References">
            <Rows rows={[
              ["CVE", e.cveStatus === "not-applicable" ? <span className="kit-muted">Not applicable</span> : e.cve.length ? e.cve.join(", ") : <span className="kit-muted">Unknown</span>],
              ["CWE", list(e.cwe, "None recorded")],
              ["CVSS", e.cvss ? `${e.cvss.score} (v${e.cvss.version}) ${e.cvss.vector}` : <span className="kit-muted">Not scored</span>],
              ["EPSS", e.epss ? `${(e.epss.value * 100).toFixed(1)}% as of ${e.epss.date} — ${e.epss.source}` : <span className="kit-muted">Unknown</span>],
              ["KEV", e.kev ? `${e.kev.listed ? "Listed" : "Not listed"} as of ${e.kev.date} — ${e.kev.source}` : <span className="kit-muted">Unknown</span>],
              ["Exposure", titleCase(e.exposure)], ["Asset importance", titleCase(e.assetImportance)], ["Origin", titleCase(e.origin)],
            ]} />
            <p className="kit-small kit-muted" style={{ marginTop: 6 }}>Advisory metadata is attributed information. It is not proof that this asset is affected.</p>
          </Section>
          <Section title="Limitations"><Text value={e.limitations} /></Section>
          {e.dispositionDetail ? (
            <Section title="Accepted risk"><Rows rows={[["Risk owner", e.dispositionDetail.owner], ["Approver", e.dispositionDetail.approver], ["Expiry", e.dispositionDetail.expiry ? formatDate(e.dispositionDetail.expiry) : <span className="kit-muted">No expiry</span>], ["Compensating controls", e.dispositionDetail.compensatingControls]]} /></Section>
          ) : null}
          <Section title="Remediation summary"><Rows rows={[["Status", <RemediationChip key="r" state={e.remediationStatus} />], ["Owner", e.owner ?? <span className="kit-muted">Not assigned</span>], ["Due", e.dueDate ? formatDate(e.dueDate) : <span className="kit-muted">No due date</span>], ["Fixed", e.fixedDate ? formatDate(e.fixedDate) : <span className="kit-muted">Not fixed</span>], ["Verification", <VerificationChip key="v" state={e.verification} />]]} /></Section>
        </>
      ) : null}
      {e.kind === "observation" ? (
        <Section title="Recorded value">
          <Rows rows={Object.entries(e.value).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : v === null ? null : mono(String(v))])} />
          <p className="kit-small kit-muted" style={{ marginTop: 6 }}>Recorded values are immutable source data and are shown as plain text.</p>
        </Section>
      ) : null}
      {e.kind === "remediation" ? (
        <>
          <Section title="Recommendation"><Text value={e.recommendation} /></Section>
          <Section title="Outcome"><Text value={e.outcome} empty="No outcome recorded yet" /></Section>
        </>
      ) : null}
      {e.kind === "evidence" ? (
        <>
          <Section title="Artifact"><Rows rows={[["File name", mono(e.filename)], ["Media type", e.mediaType], ["Byte size", `${e.byteSize.toLocaleString()} bytes`], ["Original timestamp", formatDateTime(e.originalAt)], ["Retention class", titleCase(e.retentionClass)]]} /></Section>
          <Section title="Redaction"><Rows rows={[["State", titleCase(e.redaction.state)], ["Note", e.redaction.note || <span className="kit-muted">None</span>], ["Derivative SHA-256", e.redaction.derivativeHash ? mono(e.redaction.derivativeHash) : <span className="kit-muted">No derivative</span>], ["Marked by", e.redaction.by ? `${e.redaction.by}, ${formatDateTime(e.redaction.at)}` : <span className="kit-muted">—</span>]]} /></Section>
          <Section title="Limitations"><Text value={e.limitations} /></Section>
        </>
      ) : null}
      {["asset", "service", "technology", "endpoint"].includes(e.kind)
        ? <Section title="Fields"><Rows rows={summaryRows(e, assetScanning)} /></Section> : null}
      <Section title="Provenance">
        <Rows rows={[
          ["Entity ID", mono(e.id)], ["Node ID", mono(detail.node.id)], ["Revision", String(e.revision)],
          ["Created", `${formatDateTime(e.createdAt)} by ${name(e.createdBy)}`], ["Last changed", `${formatDateTime(e.updatedAt)} by ${name(e.updatedBy)}`],
          ["Source observations", String(detail.observations.length)],
        ]} />
      </Section>
    </>
  );
}

// ---------------------------------------------------------------- evidence

function EvidencePreview({ evidence }: { evidence: Evidence }) {
  const engagementId = useEngage((s) => s.engagementId)!;
  const mayOriginal = useApp((s) => s.permissions.includes("evidence.read-original"));
  const hasDerivative = evidence.redaction.state === "redacted";
  const [variant, setVariant] = useState<"original" | "redacted" | undefined>(undefined);
  const [state, setState] = useState<{ content: EvidenceContent | null; error: unknown; loading: boolean }>({ content: null, error: null, loading: true });
  const [verify, setVerify] = useState<{ result: VerifyResult | null; error: unknown; busy: boolean }>({ result: null, error: null, busy: false });
  const seq = useRef(0);
  const load = () => {
    const mine = ++seq.current;
    setState({ content: null, error: null, loading: true });
    api.evidenceContent(engagementId, evidence.id, variant).then(
      (content) => { if (mine === seq.current) setState({ content, error: null, loading: false }); },
      (error) => { if (mine === seq.current) setState({ content: null, error, loading: false }); },
    );
  };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [engagementId, evidence.id, evidence.revision, variant]);
  useEffect(() => { setVerify({ result: null, error: null, busy: false }); setVariant(undefined); }, [evidence.id]);

  const runVerify = () => {
    setVerify({ result: null, error: null, busy: true });
    api.verifyEvidence(engagementId, evidence.id).then(
      (result) => { setVerify({ result, error: null, busy: false }); useEngage.setState((s) => ({ detailEpoch: s.detailEpoch + 1 })); },
      (error) => setVerify({ result: null, error, busy: false }),
    );
  };
  const c = state.content;
  const downloadIt = () => {
    if (!c) return;
    const bytes = c.encoding === "base64" ? Uint8Array.from(atob(c.content), (ch) => ch.charCodeAt(0)) : new TextEncoder().encode(c.content);
    // Always offered as an opaque download so the browser never interprets evidence as a page.
    saveBlob(new Blob([bytes], { type: "application/octet-stream" }), c.variant === "redacted" ? `redacted-${c.filename}` : c.filename);
  };

  return (
    <div className="kit-stack-sm">
      <div className="kit-row-wrap">
        {hasDerivative && mayOriginal ? (
          <select className="kit-select" style={{ width: "auto" }} aria-label="Representation" value={variant ?? "redacted"} onChange={(e) => setVariant(e.target.value as "original" | "redacted")}>
            <option value="redacted">Redacted derivative</option>
            <option value="original">Original artifact</option>
          </select>
        ) : null}
        <Button small icon="shield" busy={verify.busy} onClick={runVerify}>Verify hash</Button>
        <Button small icon="download" disabled={!c} onClick={downloadIt}>Download</Button>
      </div>
      {verify.result ? (
        <div className={cx("kit-banner", verify.result.match ? "kit-banner--ok" : "kit-banner--error")} role="status">
          <Icon name={verify.result.match ? "check" : "alert"} />
          <span className="kit-break">{verify.result.match ? "Stored bytes match the recorded SHA-256." : "Hash mismatch: the stored bytes differ from the recorded SHA-256."} <span className="kit-mono">{shortHash(verify.result.computedHash, 20)}</span></span>
        </div>
      ) : null}
      {verify.error ? <ErrorBanner error={verify.error} /> : null}
      {state.loading ? <Loading label="Loading preview…" /> : null}
      {state.error ? <ErrorBanner error={state.error} onRetry={load} /> : null}
      {c ? (
        <>
          <p className="kit-small kit-muted">
            Showing the {c.variant === "redacted" ? "redacted derivative" : "original artifact"} as inert {c.encoding === "utf8" ? "text" : "data"} · SHA-256 <span className="kit-mono">{shortHash(c.hash, 16)}</span>
          </p>
          {c.encoding === "utf8"
            ? <pre className="kit-pre" tabIndex={0} aria-label="Evidence content, plain text">{c.content}</pre>
            : c.mediaType === "image/png" || c.mediaType === "image/jpeg"
              ? <img className="eg-evidence-img" alt={`Evidence image: ${evidence.title}`} src={`data:${c.mediaType};base64,${c.content}`} />
              : <p className="kit-muted">No inline preview for this media type. Download the artifact to inspect it.</p>}
        </>
      ) : null}
    </div>
  );
}

function EvidenceTab({ detail }: { detail: NodeDetail }) {
  const e = detail.node.entity;
  const [open, setOpen] = useState<string | null>(null);
  const ctx = contextFor(detail.node);
  const actions = actionsFor(ctx).filter((a) => ["evidence.attach", "evidence.link", "evidence.review", "evidence.redact"].includes(a.def.id));
  const bar = (
    <div className="kit-row-wrap">
      {actions.map((a) => <Button key={a.def.id} small icon={a.def.icon} disabledReason={a.reason} onClick={() => a.def.run(ctx)}>{a.label}</Button>)}
    </div>
  );
  if (e.kind === "evidence") {
    return (
      <>
        <Section title="Review state">
          <div className="kit-row-wrap"><EvidenceStateChips review={e.reviewState} redaction={e.redaction.state} available={e.available} /></div>
          <Rows rows={[["Source", e.source], ["SHA-256", mono(e.contentHash)], ["Imported", `${formatDateTime(e.importedAt)} by ${e.importerName}`]]} />
          {e.redaction.note ? <p className="kit-small kit-secondary">Redaction note: {e.redaction.note}</p> : null}
          {bar}
        </Section>
        <Section title="Safe preview"><EvidencePreview evidence={e} /></Section>
      </>
    );
  }
  return (
    <>
      <Section title={`Evidence (${detail.evidence.length})`} aside={null}>
        {bar}
        {detail.evidence.length === 0 ? <p className="kit-muted">No evidence is linked to this entity yet.</p> : (
          <ul className="eg-evidence-list" aria-label="Linked evidence">
            {detail.evidence.map(({ evidence, relationship, nodeId }) => (
              <li key={evidence.id} className="eg-evidence-item">
                <div className="kit-row">
                  <Icon name="file" size={15} />
                  <strong className="kit-grow kit-break">{evidence.title}</strong>
                  <Chip tone={relationship === "contradicts" ? "danger" : relationship === "supports" ? "accent" : undefined}>{titleCase(relationship)}</Chip>
                </div>
                <div className="kit-row-wrap" style={{ gap: 4 }}><EvidenceStateChips review={evidence.reviewState} redaction={evidence.redaction.state} available={evidence.available} /></div>
                <p className="kit-small kit-muted kit-break">{evidence.source} · {formatDate(evidence.importedAt)} · SHA-256 <span className="kit-mono">{shortHash(evidence.contentHash)}</span></p>
                <div className="kit-row-wrap">
                  <Button small icon="eye" aria-expanded={open === evidence.id} onClick={() => setOpen(open === evidence.id ? null : evidence.id)}>{open === evidence.id ? "Hide preview" : "Preview"}</Button>
                  {nodeId ? <Button small icon="crosshair" onClick={() => useEngage.getState().select([nodeId], { focus: true, tab: "evidence" })}>Open evidence</Button> : null}
                </div>
                {open === evidence.id ? <EvidencePreview evidence={evidence} /> : null}
              </li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

// ---------------------------------------------------------------- actions / history / notes

function ActionsTab({ node }: { node: GraphNode }) {
  // Re-read pin/collapse state so labels stay current.
  useGraphView((s) => s.pinned);
  useGraphView((s) => s.collapsed);
  useApp((s) => s.permissions);
  const ctx = contextFor(node);
  const actions = actionsFor(ctx);
  return (
    <>
      {GROUP_ORDER.map((group) => {
        const items = actions.filter((a) => a.def.group === group);
        if (items.length === 0) return null;
        return (
          <Section key={group} title={group}>
            <ul className="eg-actions">
              {items.map((a) => (
                <li key={a.def.id}>
                  <button type="button" className="eg-action" aria-disabled={a.reason ? true : undefined} onClick={() => { if (!a.reason) a.def.run(ctx); }}>
                    <Icon name={a.def.icon} size={16} />
                    <span className="kit-grow">
                      <span className="eg-action__label">{a.label}</span>
                      <span className="eg-action__desc">{a.def.description}</span>
                      {a.reason ? <span className="eg-action__reason"><Icon name="info" size={12} />Unavailable: {a.reason}</span> : null}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </Section>
        );
      })}
      <p className="kit-small kit-muted">These are reviewed, operator-initiated actions. Only two touch an asset: approved discovery and running a module you name. Both confirm the target is a usable address (never a hostname) before they start; the authorization is your action.</p>
    </>
  );
}

function HistoryTab({ detail }: { detail: NodeDetail }) {
  return (
    <>
      <Section title={`Change history (${detail.history.length})`}>
        {detail.history.length === 0 ? <p className="kit-muted">No recorded changes.</p> : (
          <ol className="eg-history">
            {detail.history.map((h) => (
              <li key={h.id} className={cx(h.outcome !== "ok" && "is-failed")}>
                <div className="kit-break">{h.summary}</div>
                {typeof h.details?.rationale === "string" ? <div className="kit-small kit-secondary kit-break">Rationale: {h.details.rationale}</div> : null}
                <div className="kit-small kit-muted"><strong>{h.actorName}</strong> · <time dateTime={h.at} title={formatRelative(h.at)}>{formatDateTime(h.at)}</time> · revision {h.engagementRevision}{h.outcome !== "ok" ? ` · ${h.outcome}` : ""}</div>
              </li>
            ))}
          </ol>
        )}
      </Section>
      <Section title={`Source observations (${detail.observations.length})`}>
        {detail.observations.length === 0 ? <p className="kit-muted">No source observations recorded for this entity.</p> : (
          <ul className="eg-obs">
            {detail.observations.map((o) => (
              <li key={o.id}>
                <div className="kit-row"><strong className="kit-grow kit-break">{o.title}</strong><Chip tone={o.status === "recorded" ? "accent" : undefined}>{titleCase(o.status)}</Chip></div>
                <div className="kit-small kit-muted">{o.tool} · observed {formatDateTime(o.observedAt)}</div>
                <div className="kit-small kit-mono kit-break">{Object.entries(o.value).filter(([, v]) => v !== null).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("|") : String(v)}`).join("  ").slice(0, 400)}</div>
              </li>
            ))}
          </ul>
        )}
        <p className="kit-small kit-muted">Source observations are immutable. Reconciliation updates the current summary and keeps earlier records.</p>
      </Section>
    </>
  );
}

function NoteItem({ note }: { note: Note }) {
  const engagementId = useEngage((s) => s.engagementId)!;
  const me = useApp((s) => s.user);
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(note.text);
  const submit = useSubmit();
  const save = () => submit.run(async () => {
    await api.editNote(engagementId, note.id, text, note.revision);
    setEditing(false);
    await afterWrite();
  });
  return (
    <li className="eg-note">
      <div className="kit-row kit-small kit-muted">
        <strong className="kit-grow">{note.authorName}</strong>
        <time dateTime={note.createdAt}>{formatDateTime(note.createdAt)}</time>
        {note.revision > 1 ? <span>· edited {formatDateTime(note.updatedAt)}</span> : null}
        {me?.id === note.authorId && !editing ? <IconButton icon="note" label="Edit note" size={13} onClick={() => { setText(note.text); setEditing(true); }} /> : null}
      </div>
      {editing ? (
        <div className="kit-stack-sm">
          <textarea className="kit-textarea" aria-label="Edit note" value={text} onChange={(e) => setText(e.target.value)} />
          {submit.error ? <ErrorBanner error={submit.error} /> : null}
          <div className="kit-row"><Button small variant="primary" busy={submit.busy} disabled={!text.trim()} onClick={save}>Save</Button><Button small onClick={() => setEditing(false)}>Cancel</Button></div>
        </div>
      ) : <div className="kit-md kit-break"><Markdown remarkPlugins={[remarkGfm]}>{note.text}</Markdown></div>}
    </li>
  );
}

function NotesTab({ detail }: { detail: NodeDetail }) {
  const engagementId = useEngage((s) => s.engagementId)!;
  const canWrite = useApp((s) => s.permissions.includes("note.write"));
  const role = useApp((s) => s.user?.role);
  const [text, setText] = useState("");
  const submit = useSubmit();
  const add = () => submit.run(async () => {
    await api.addNote(engagementId, detail.node.id, text);
    setText("");
    await afterWrite();
    toast.ok("Note added");
  });
  return (
    <>
      <Section title="Add note">
        <textarea className="kit-textarea" aria-label="New note" placeholder="Markdown is supported. Notes are attributed and time-stamped." value={text} disabled={!canWrite} onChange={(e) => setText(e.target.value)} />
        {submit.error ? <ErrorBanner error={submit.error} /> : null}
        <div><Button small variant="primary" icon="plus" busy={submit.busy} disabled={!text.trim()} disabledReason={canWrite ? null : `Your role (${role}) is not permitted to add notes.`} onClick={add}>Add note</Button></div>
      </Section>
      <Section title={`Notes (${detail.notes.length})`}>
        {detail.notes.length === 0 ? <p className="kit-muted">No notes yet.</p> : <ul className="eg-notes">{detail.notes.map((n) => <NoteItem key={n.id} note={n} />)}</ul>}
      </Section>
    </>
  );
}

// ---------------------------------------------------------------- chat

/** What the Chat tab sends as prior conversation: the question and the answer, nothing else. */
function priorTurns(turns: ChatTurn[]) {
  return turns.map((t) => ({ question: t.question, answer: t.answer }));
}

function ChatTab({ detail }: { detail: NodeDetail }) {
  const engagementId = useEngage((s) => s.engagementId)!;
  const nodeId = detail.node.id;
  // Keyed by identity as well as node: an answer may quote evidence only this role could read, so
  // switching identity must not carry the thread over. The store is read, not subscribed to a
  // missing key, so a key change re-renders with the other identity's thread.
  const userId = useApp((s) => s.user?.id);
  const key = chatKey(userId, nodeId);
  const turns = useChat((s) => s.threads[key]) ?? [];
  const chat = useApp((s) => s.capabilities?.chat);
  const unavailable = useApp((s) => s.capabilities?.chatUnavailableReason);
  const canRead = useApp((s) => s.permissions.includes("graph.read"));
  const [question, setQuestion] = useState("");
  const [pending, setPending] = useState<{ sessionId: string; action: ChatPending; question: string } | null>(null);
  const submit = useSubmit();
  const decide = useSubmit();
  const endRef = useRef<HTMLDivElement>(null);
  // A ref, not the `busy` state: two Enter presses in one frame both read the pre-render value.
  const inFlight = useRef(false);

  // A new answer scrolls into view; a long thread would otherwise hide it below the fold.
  useEffect(() => { endRef.current?.scrollIntoView({ block: "nearest" }); }, [turns.length, submit.busy]);

  const send = () => {
    const text = question.trim();
    if (!text || inFlight.current) return;
    const prior = priorTurns(turns);
    const askedFor = key;
    inFlight.current = true;
    submit.run(async () => {
      try {
        const reply = await api.chat(engagementId, nodeId, { question: text, turns: prior });
        if (reply.status === "pending" && reply.pending && reply.sessionId) {
          setPending({ sessionId: reply.sessionId, action: reply.pending, question: text });
        } else {
          useChat.getState().append(askedFor, {
            question: text, answer: reply.answer, context: reply.context ?? [],
            model: reply.model, at: new Date().toISOString(),
          });
        }
        setQuestion("");
      } finally {
        inFlight.current = false;
      }
    });
  };
  const resolvePending = (decision: "approve" | "reject") => {
    const current = pending;
    if (!current) return;
    void decide.run(async () => {
      const reply = await api.chatResume(engagementId, nodeId, { sessionId: current.sessionId, decision });
      if (reply.status === "pending" && reply.pending && reply.sessionId) {
        setPending({ sessionId: reply.sessionId, action: reply.pending, question: current.question });
        return;
      }
      setPending(null);
      useChat.getState().append(key, {
        question: current.question, answer: reply.answer, context: reply.context ?? [],
        model: reply.model, at: new Date().toISOString(),
      });
      if (decision === "approve") void afterWrite();
    });
  };
  const disabledReason = !canRead ? "Your role is not permitted to read this engagement."
    : chat && !chat.available ? unavailable ?? "Chat is not configured." : null;

  return (
    <>
      <Section title="Discuss this finding" aside={turns.length ? <Button small onClick={() => useChat.getState().clear(key)}>Clear</Button> : null}>
        <p className="kit-small kit-secondary">
          Answers come from this engagement&apos;s committed record — the node, what it links to, the evidence
          you may read, and what earlier steps found. The model can propose a scan or a module run, but nothing touches a target until you approve it.
        </p>
        <Rows rows={[
          ["Model", chat?.model ? mono(chat.model) : <span className="kit-muted">Not configured</span>],
          ["Grounding", "This node, its linked records, readable evidence, notes and engagement findings"],
        ]} />
        {chat && !chat.available ? (
          <div className="kit-banner kit-banner--warn" role="status"><Icon name="info" /><span className="kit-break">{unavailable}</span></div>
        ) : null}
      </Section>
      {turns.length === 0 ? <p className="kit-muted" style={{ padding: "0 16px" }}>No questions yet. Ask what this record establishes, or what to check next.</p> : (
        <ol className="eg-chat" aria-label="Discussion">
          {turns.map((t, i) => (
            <li key={`${t.at}-${i}`} className="eg-chat__turn">
              <div className="eg-chat__q"><Icon name="user" size={14} /><span className="kit-break">{t.question}</span></div>
              <div className="eg-chat__a kit-md kit-break"><Markdown remarkPlugins={[remarkGfm]}>{t.answer}</Markdown></div>
              <div className="eg-chat__meta">
                {t.model ? <span className="kit-mono">{t.model}</span> : null}
                <span>{formatDateTime(t.at)}</span>
                {t.context.length ? <span title={t.context.join(", ")}>grounded in {plural(t.context.length, "section")}</span> : null}
              </div>
            </li>
          ))}
        </ol>
      )}
      {pending ? (
        <div className="kit-banner kit-banner--warn eg-approve" role="alertdialog" aria-label="Approve action">
          <Icon name="alert" />
          <div className="kit-grow">
            <strong>The assistant wants to run a live action.</strong>
            <p className="kit-small kit-break" style={{ margin: "4px 0" }}>{pending.action.summary}</p>
            <p className="kit-small kit-muted">It touches a real target. Approve only if you authorize it; rejecting lets the assistant continue without it.</p>
            <div className="kit-row-wrap" style={{ marginTop: 6 }}>
              <Button small variant="danger" busy={decide.busy} onClick={() => resolvePending("approve")}>Approve and run</Button>
              <Button small busy={decide.busy} onClick={() => resolvePending("reject")}>Reject</Button>
            </div>
          </div>
        </div>
      ) : null}
      <Section title="Ask a question">
        <textarea
          className="kit-textarea" aria-label="Question about this record" value={question}
          placeholder="For example: what does this record establish, and what would confirm it?"
          disabled={!!disabledReason || submit.busy} onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            // Enter sends; Shift+Enter keeps a newline, so a multi-line question is still possible.
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send(); }
          }}
        />
        {submit.error ? <ErrorBanner error={submit.error} onRetry={send} /> : null}
        <div className="kit-row">
          <Button small variant="primary" icon="info" busy={submit.busy} disabled={!question.trim()}
            disabledReason={disabledReason} onClick={send}>Ask</Button>
          <span className="kit-small kit-muted kit-grow">Enter sends · Shift+Enter adds a line</span>
        </div>
      </Section>
      <div ref={endRef} />
    </>
  );
}

// ---------------------------------------------------------------- shells

function EngagementOverview() {
  const engagement = useEngage((s) => s.engagement);
  const graph = useEngage((s) => s.graph);
  if (!engagement || !graph) return null;
  const counts = kindCounts(graph.nodes);
  return (
    <div className="eg-insp__scroll">
      <Section title="Engagement">
        <Rows rows={[["Name", engagement.name], ["Owner", engagement.ownerName], ["Window", `${formatDate(engagement.windowStart)} – ${formatDate(engagement.windowEnd)}`], ["Revision", String(graph.revision)], ["Last change", formatDateTime(engagement.updatedAt)]]} />
      </Section>
      <Section title="Purpose"><Text value={engagement.purpose} /></Section>
      <Section title="Permitted assets"><ul className="eg-scope">{engagement.scope.map((s) => <li key={s} className="kit-mono">{s}</li>)}</ul></Section>
      <Section title="Entities">
        <ul className="eg-counts">
          {(Object.keys(counts) as Array<keyof typeof counts>).map((k) => (<li key={k}><Icon name={KIND_ICON[k]} size={14} /><span className="kit-grow">{KIND_PLURAL[k]}</span><span className="kit-num">{counts[k]}</span></li>))}
        </ul>
      </Section>
      <p className="kit-small kit-muted" style={{ padding: "0 16px 16px" }}>Select a node to see its details, evidence and available actions. Selecting never contacts an asset.</p>
    </div>
  );
}

function MultiSelection({ ids }: { ids: string[] }) {
  const graph = useEngage((s) => s.graph);
  const nodes = ids.map((id) => nodeById(graph, id)).filter((n): n is GraphNode => !!n);
  const counts = kindCounts(nodes);
  const view = useGraphView.getState();
  return (
    <div className="eg-insp__scroll">
      <Section title={`${nodes.length} entities selected`}>
        <p className="kit-small kit-secondary">{(Object.keys(counts) as Array<keyof typeof counts>).filter((k) => counts[k]).map((k) => plural(counts[k], KIND_LABEL[k].toLowerCase())).join(", ")}</p>
        <div className="kit-row-wrap">
          <Button small icon="fit" onClick={() => useEngage.getState().focusNodes(ids)}>Fit selection</Button>
          <Button small icon="pin" onClick={() => view.setPinned(ids, true)}>Pin</Button>
          <Button small onClick={() => view.setPinned(ids, false)}>Unpin</Button>
          <Button small icon="x" onClick={() => useEngage.getState().select([])}>Clear</Button>
        </div>
        <p className="kit-small kit-muted">Bulk actions change the view only. Review and evidence actions are taken one entity at a time.</p>
      </Section>
      <Section title="Selection">
        <ul className="eg-linked">
          {nodes.map((n) => (
            <li key={n.id}><button type="button" className="eg-linked__item" onClick={() => useEngage.getState().select([n.id], { focus: true })}>
              <Icon name={KIND_ICON[n.entityKind]} size={14} /><span className="kit-grow kit-ellipsis">{n.label}</span><span className="eg-linked__rel">{KIND_LABEL[n.entityKind]}</span>
            </button></li>
          ))}
        </ul>
      </Section>
    </div>
  );
}

export function NodeInspector() {
  const selection = useEngage((s) => s.selection);
  const tab = useEngage((s) => s.inspectorTab);
  const graph = useEngage((s) => s.graph);
  const single = selection.length === 1 ? selection[0] : null;
  const node = useMemo(() => nodeById(graph, single), [graph, single]);
  const { detail, error, loading, reload } = useNodeDetail(node ? node.id : null);
  const present = node ? presentNode(node) : null;

  return (
    <aside className="eg-insp" aria-label="Inspector">
      <header className="eg-insp__head">
        {node && present ? (
          <>
            <span className={cx("eg-insp__icon", present.severity && `eg-node--sev-${present.severity}`)}><Icon name={KIND_ICON[node.entityKind]} size={18} /></span>
            <div className="kit-grow" style={{ minWidth: 0 }}>
              <div className="kit-small kit-muted">{present.kindLabel}</div>
              <h2 className="eg-insp__title" title={node.label}>{node.label}</h2>
            </div>
          </>
        ) : (
          <div className="kit-grow"><div className="kit-small kit-muted">Inspector</div><h2 className="eg-insp__title">{selection.length > 1 ? "Multiple selection" : "Engagement"}</h2></div>
        )}
        <IconButton icon="x" label="Hide inspector" onClick={() => useEngage.getState().setInspectorOpen(false)} />
      </header>
      {selection.length > 1 ? <MultiSelection ids={selection} /> : !node ? <EngagementOverview /> : (
        <>
          <Tabs tabs={TABS.map((t) => (t.id === "notes" ? { ...t, count: node.noteCount } : t))} value={tab} onChange={(t) => useEngage.getState().setTab(t)} label="Inspector sections" idBase="eg-insp" />
          <div className="eg-insp__scroll" role="tabpanel" id="eg-insp-panel" aria-labelledby={`eg-insp-tab-${tab}`} tabIndex={0}>
            {error ? <div style={{ padding: 12 }}><ErrorBanner error={error} onRetry={reload} /></div> : null}
            {tab === "actions" ? <ActionsTab node={node} />
              : !detail ? (loading ? <Loading /> : !error ? <EmptyState title="Nothing to show" /> : null)
              : tab === "overview" ? <OverviewTab detail={detail} />
              : tab === "details" ? <DetailsTab detail={detail} />
              : tab === "evidence" ? <EvidenceTab detail={detail} />
              : tab === "history" ? <HistoryTab detail={detail} />
              : tab === "chat" ? <ChatTab detail={detail} />
              : <NotesTab detail={detail} />}
          </div>
        </>
      )}
    </aside>
  );
}
