// Reusable findings-report parts. Every figure shown comes from the snapshot's
// deterministicSummary or its snapshotted records; nothing is recalculated here.

import type { ReactNode } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  REMEDIATION_STATES, SEVERITIES, type FindingsReportSnapshot, type ReportRecord, type SnapshotFinding,
} from "../../shared/contracts.ts";
import { summarySentences } from "../../shared/security-report-model.ts";
import { formatBytes, formatDate, formatDateTime, titleCase } from "../format.ts";
import { Icon, SEVERITY_ICON, type IconName } from "../icons.tsx";
import { DispositionChip, REMEDIATION_META, RemediationChip, SeverityChip, VALIDATION_META, ValidationChip, VerificationChip } from "../ui.tsx";
import { GraphSnapshotSvg } from "./graph-svg.tsx";

type S = FindingsReportSnapshot;

const unknown = <span className="kr-unknown">Unknown</span>;
const fid = (id: string) => id.replace(/^fnd_/, "F-").slice(0, 10).toUpperCase();
const eid = (id: string) => id.replace(/^evd_/, "E-").slice(0, 10).toUpperCase();

export function SafeMarkdown({ children }: { children: string }) {
  // No raw HTML and no images: narrative never triggers a remote request.
  return <div className="kit-md"><Markdown remarkPlugins={[remarkGfm]} disallowedElements={["img"]}>{children}</Markdown></div>;
}

function Tile({ label, value, note, tone }: { label: string; value: ReactNode; note?: ReactNode; tone?: "alert" }) {
  return (
    <div className={`kr-tile${tone ? ` kr-tile--${tone}` : ""}`}>
      <div className="kr-tile__label">{label}</div>
      <div className="kr-tile__value">{value}</div>
      {note ? <div className="kr-tile__note">{note}</div> : null}
    </div>
  );
}

/** One row per category: name, thin bar on a shared baseline, count. Doubles as its own table. */
function MeterList({ rows, caption }: { rows: Array<{ key: string; label: string; icon?: IconName; value: number; className?: string }>; caption: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <table className="kr-meters" aria-label={caption}>
      <tbody>
        {rows.map((r) => (
          <tr key={r.key}>
            <th scope="row"><span className="kr-meters__name">{r.icon ? <Icon name={r.icon} size={14} /> : null}{r.label}</span></th>
            <td className="kr-meters__track" aria-hidden="true">
              {r.value > 0 ? <span className={`kr-meters__bar ${r.className ?? ""}`} style={{ width: `${Math.max(1.5, (r.value / max) * 100)}%` }} /> : null}
            </td>
            <td className="kr-meters__value">{r.value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ---------------------------------------------------------------- sections

export function SummarySection({ s }: { s: S }) {
  const m = s.deterministicSummary;
  const rate = m.onTimeRemediation.rate;
  return (
    <>
      <div className="kr-tiles">
        <Tile label="Findings included" value={m.findingCount} note={`${m.applicable} applicable`} />
        <Tile label="Open" value={m.open} note={`${m.resolved} resolved`} />
        <Tile label="Open high or critical" value={m.openHighCritical} tone={m.openHighCritical > 0 ? "alert" : undefined} />
        <Tile label="Open past due" value={m.openOverdue.count} note={`${m.openOverdue.openWithoutDueDate} open without a due date`} tone={m.openOverdue.count > 0 ? "alert" : undefined} />
        <Tile label="Fixed on time" value={rate === null ? "Undefined" : `${Math.round(rate * 100)}%`}
          note={rate === null ? "No resolved finding has both a due date and a fixed date" : `${m.onTimeRemediation.onTime} of ${m.onTimeRemediation.eligible} eligible`} />
      </div>
      <div className="kr-computed">
        <h4>Computed summary</h4>
        {summarySentences(m).map((line, i) => <p key={i}>{line}</p>)}
        <p className="kr-fine">Figures are calculated by {m.modelVersion} from the snapshot at {formatDateTime(m.referenceTime)}. The on-time rate is shown next to the past-due count because the rate alone hides an overdue backlog.</p>
      </div>
    </>
  );
}

export function ExclusionsBlock({ s }: { s: S }) {
  return (
    <section className="kr-exclusions" aria-label="What this report excludes">
      <h4>What this report excludes</h4>
      {s.exclusions.length === 0 ? <p>Nothing was excluded by scope or filter options. Evidence appears according to its review and redaction state.</p> : (
        <ul>{s.exclusions.map((x, i) => <li key={i}><strong>{x.what}: {x.count}</strong> — {x.reason}</li>)}</ul>
      )}
      <p className="kr-fine">Scope: {s.scope.mode === "all" ? "entire engagement" : "selected assets and findings"}. Filters applied in the graph view do not affect a report.</p>
    </section>
  );
}

export function NarrativeSection({ record }: { record: ReportRecord }) {
  if (!record.reviewedNarrative.trim()) {
    return <p className="kr-unknown">No reviewed narrative has been written for this version. The figures and findings below are complete without it.</p>;
  }
  return (
    <>
      <SafeMarkdown>{record.reviewedNarrative}</SafeMarkdown>
      <p className="kr-fine">Narrative written or approved by {record.narrativeEditedBy ?? "the author"}. It summarizes the structured data and does not add facts.</p>
    </>
  );
}

export function ScopeSection({ s }: { s: S }) {
  const c = s.assessmentCoverage;
  return (
    <>
      <dl className="kr-dl">
        <dt>Purpose</dt><dd>{s.scope.purpose}</dd>
        <dt>Assessment window</dt><dd>{formatDate(c.window.start)} – {formatDate(c.window.end)}</dd>
        <dt>Permitted assets</dt><dd className="kr-mono">{c.scopeEntries.join(", ")}</dd>
        <dt>Assets in this report</dt><dd className="kr-mono">{s.scope.includedAssets.join(", ") || "None"}</dd>
        <dt>Coverage</dt>
        <dd>{c.assetsIncluded} of {c.assetsInEngagement} engagement assets included; {c.assetsWithObservations} with recorded observations; {c.importCount} committed import{c.importCount === 1 ? "" : "s"}.</dd>
        <dt>No recorded observations</dt><dd className="kr-mono">{c.assetsWithoutObservations.length ? c.assetsWithoutObservations.join(", ") : "None"}</dd>
      </dl>
      <p className="kr-note">{c.statement}</p>
    </>
  );
}

export function SeveritySection({ s }: { s: S }) {
  const m = s.deterministicSummary;
  return <MeterList caption="Findings by severity" rows={SEVERITIES.map((sev) => ({ key: sev, label: titleCase(sev), icon: SEVERITY_ICON[sev], value: m.bySeverity[sev], className: `kr-bar--${sev}` }))} />;
}

export function ValidationSection({ s }: { s: S }) {
  const m = s.deterministicSummary;
  const order = ["confirmed", "potential", "unreviewed", "inconclusive", "not-supported"] as const;
  return (
    <>
      <MeterList caption="Findings by validation status" rows={order.map((v) => ({ key: v, label: VALIDATION_META[v].label, icon: VALIDATION_META[v].icon, value: m.byValidation[v] }))} />
      <p className="kr-fine">Each finding is counted once. Disposition: {m.byDisposition.active} active, {m.byDisposition["false-positive"]} false positive, {m.byDisposition["accepted-risk"]} accepted risk. Potential and unreviewed findings are not confirmed.</p>
    </>
  );
}

export function RemediationMetricsSection({ s }: { s: S }) {
  const m = s.deterministicSummary;
  const t = m.timeToRemediation;
  const rate = m.onTimeRemediation.rate;
  return (
    <>
      <div className="kr-tiles">
        <Tile label="Open past due" value={m.openOverdue.count} note={`of ${m.openOverdue.openWithDueDate} open with a due date`} tone={m.openOverdue.count > 0 ? "alert" : undefined} />
        <Tile label="Open without due date" value={m.openOverdue.openWithoutDueDate} />
        <Tile label="Fixed on time" value={rate === null ? "Undefined" : `${Math.round(rate * 100)}%`} note={rate === null ? "No eligible resolved findings" : `${m.onTimeRemediation.onTime} of ${m.onTimeRemediation.eligible} eligible`} />
        <Tile label="Median time to remediation" value={t.median === null ? "Unknown" : `${t.median} days`} note={t.sampleSize === 0 ? "No resolved finding records both dates" : `n = ${t.sampleSize}; range ${t.min}–${t.max} days`} />
      </div>
      <MeterList caption="Applicable findings by remediation status" rows={REMEDIATION_STATES.map((st) => ({ key: st, label: REMEDIATION_META[st].label, icon: REMEDIATION_META[st].icon, value: m.byRemediationStatus[st], className: st === "resolved" ? "kr-bar--resolved" : "" }))} />
      <p className="kr-fine">{m.definitions.openOverdue} {m.definitions.onTimeRemediation}</p>
    </>
  );
}

export function BaselineSection({ s }: { s: S }) {
  const ch = s.deterministicSummary.changes;
  if (!ch) return null;
  const title = (id: string) => s.findings.find((f) => f.id === id)?.title ?? id;
  const group = (label: string, ids: string[]) => (
    <div className="kr-change"><h4>{label} <span className="kr-count">{ids.length}</span></h4>{ids.length ? <ul>{ids.map((id) => <li key={id}>{title(id)}</li>)}</ul> : <p className="kr-unknown">None</p>}</div>
  );
  return (
    <>
      <p>Compared with the published report snapshot of {formatDateTime(ch.baselineCreatedAt)}.</p>
      <div className="kr-changes">{group("Added", ch.added)}{group("Fixed", ch.fixed)}{group("Reopened", ch.reopened)}{group("Unchanged", ch.unchanged)}</div>
      {ch.notInCurrentScope.length ? <p className="kr-note">{ch.notInCurrentScope.length} baseline finding{ch.notInCurrentScope.length === 1 ? " is" : "s are"} not in this report&apos;s scope; their current state is unknown here.</p> : null}
      <p className="kr-fine">{s.deterministicSummary.definitions.changes}</p>
    </>
  );
}

export function TopRisksSection({ s }: { s: S }) {
  const risks = s.deterministicSummary.topRisks;
  if (risks.length === 0) return <p className="kr-unknown">No open findings are included in this snapshot.</p>;
  return (
    <>
      <table className="kr-table">
        <thead><tr><th>#</th><th>Finding</th><th>Severity</th><th>Validation</th><th>KEV</th><th>EPSS</th><th>Exposure</th><th>Asset importance</th><th>Age</th></tr></thead>
        <tbody>
          {risks.map((r, i) => (
            <tr key={r.findingId}>
              <td>{i + 1}</td>
              <td><a href={`#kr-${r.findingId}`}>{r.title}</a><div className="kr-fine">{r.affected}</div></td>
              <td><SeverityChip severity={r.severity} /></td>
              <td><ValidationChip state={r.validation} /></td>
              <td>{r.kev === "unknown" ? unknown : r.kev === "listed" ? "Listed" : "Not listed"}</td>
              <td>{r.epss ? <>{(r.epss.value * 100).toFixed(1)}%<div className="kr-fine">as of {r.epss.date}</div></> : unknown}</td>
              <td>{r.exposure === "unknown" ? unknown : titleCase(r.exposure)}</td>
              <td>{r.assetImportance === "unknown" ? unknown : titleCase(r.assetImportance)}</td>
              <td className="kr-nowrap">{r.ageDays === null ? unknown : `${r.ageDays} d`}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="kr-fine">{s.deterministicSummary.definitions.topRisks}</p>
    </>
  );
}

export function InventorySection({ s }: { s: S }) {
  if (s.assets.length === 0) return <p className="kr-unknown">No assets are included.</p>;
  return (
    <table className="kr-table">
      <thead><tr><th>Asset</th><th>Observed services</th><th>Technologies</th><th>Endpoints</th><th>Findings</th><th>Last observed</th></tr></thead>
      <tbody>
        {s.assets.map((a) => (
          <tr key={a.id}>
            <td><span className="kr-mono">{a.identifier}</span><div className="kr-fine">scope: {a.scopeEntry ?? "none"}</div></td>
            <td>{a.services.length ? a.services.map((sv) => <div key={sv.id}><span className="kr-mono">{sv.port}/{sv.transport}</span> {[sv.name, sv.product, sv.version].filter(Boolean).join(" ") || "not identified"}</div>) : <span className="kr-unknown">None observed</span>}</td>
            <td>{a.technologies.length ? a.technologies.map((t) => <div key={t.id}>{t.name} {t.version ?? <span className="kr-unknown">version unknown</span>}</div>) : <span className="kr-unknown">None observed</span>}</td>
            <td>{a.endpointCount}</td>
            <td>{a.findingIds.length}</td>
            <td>{a.lastObservedAt ? formatDate(a.lastObservedAt) : <span className="kr-unknown">No observations</span>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function GraphSection({ s }: { s: S }) {
  const g = s.graphSnapshotReference;
  if (!g || g.nodes.length === 0) return <p className="kr-unknown">No graph snapshot was captured for this report.</p>;
  return (
    <figure className="kr-figure">
      <GraphSnapshotSvg snapshot={g} />
      <figcaption>{g.nodes.length} of {g.totalNodes} in-scope entities drawn{g.hiddenNodes ? `; ${g.hiddenNodes} were hidden, collapsed or filtered in the operator's view` : ""}. {g.note}</figcaption>
    </figure>
  );
}

function FindingCard({ f, s }: { f: SnapshotFinding; s: S }) {
  const evidence = (ids: string[]) => ids.map((id) => s.evidenceReferences.find((e) => e.id === id)).filter((e): e is NonNullable<typeof e> => !!e);
  const rems = s.remediationActions.filter((r) => f.remediationIds.includes(r.id));
  return (
    <article className="kr-finding" id={`kr-${f.id}`}>
      <header className="kr-finding__head">
        <h4><span className="kr-id">{fid(f.id)}</span> {f.title}</h4>
        <div className="kr-chips"><SeverityChip severity={f.severity} /><ValidationChip state={f.validation} /><RemediationChip state={f.remediationStatus} /><DispositionChip state={f.disposition} /></div>
      </header>
      <dl className="kr-dl kr-dl--compact">
        <dt>Affected</dt><dd className="kr-mono">{f.affected}</dd>
        <dt>First / last seen</dt><dd>{formatDate(f.firstSeen)} / {formatDate(f.lastSeen)}</dd>
        <dt>CVE</dt><dd>{f.cveStatus === "not-applicable" ? "Not applicable" : f.cve.length ? f.cve.join(", ") : unknown}</dd>
        <dt>CWE</dt><dd>{f.cwe.length ? f.cwe.join(", ") : "None recorded"}</dd>
        <dt>CVSS</dt><dd>{f.cvss ? `${f.cvss.score} (v${f.cvss.version})` : "Not scored"}</dd>
        <dt>EPSS / KEV</dt><dd>{f.epss ? `${(f.epss.value * 100).toFixed(1)}% as of ${f.epss.date} (${f.epss.source})` : "EPSS unknown"}; {f.kev ? `${f.kev.listed ? "KEV listed" : "not KEV listed"} as of ${f.kev.date} (${f.kev.source})` : "KEV unknown"}</dd>
        <dt>Exposure / importance</dt><dd>{titleCase(f.exposure)} / {titleCase(f.assetImportance)}</dd>
      </dl>
      <div className="kr-finding__body">
        <div><h5>Description</h5><p>{f.description || "Not recorded."}</p></div>
        <div><h5>Impact</h5><p>{f.impact || "Not recorded."}</p></div>
        <div><h5>Recommendation</h5><p>{f.recommendation || "Not recorded."}</p></div>
        <div><h5>Severity rationale</h5><p>{f.severityRationale || "Not recorded."} <span className="kr-fine">Source: {f.severitySource || "not recorded"}.</span></p></div>
        <div><h5>Validation</h5><p>{VALIDATION_META[f.validation].label}. {f.validationRationale || "No rationale recorded."}</p>
          {f.dispositionDetail ? <p className="kr-fine">Accepted risk — owner {f.dispositionDetail.owner}, approver {f.dispositionDetail.approver}, expiry {f.dispositionDetail.expiry ? formatDate(f.dispositionDetail.expiry) : "none"}. {f.dispositionDetail.compensatingControls}</p> : null}</div>
        <div><h5>Limitations</h5><p>{f.limitations || "None recorded."}</p></div>
      </div>
      <div className="kr-finding__refs">
        <div>
          <h5>Evidence</h5>
          {f.evidenceIds.length + f.contradictingEvidenceIds.length === 0 ? <p className="kr-unknown">No evidence is linked to this finding.</p> : (
            <ul>
              {evidence(f.evidenceIds).map((e) => <li key={e.id}>Supports: <a href={`#kr-${e.id}`}>{eid(e.id)}</a> {e.title} <span className="kr-fine kr-mono">sha256 {e.contentHash.slice(0, 16)}…</span></li>)}
              {evidence(f.contradictingEvidenceIds).map((e) => <li key={e.id}>Contradicts: <a href={`#kr-${e.id}`}>{eid(e.id)}</a> {e.title} <span className="kr-fine kr-mono">sha256 {e.contentHash.slice(0, 16)}…</span></li>)}
            </ul>
          )}
        </div>
        <div>
          <h5>Remediation</h5>
          {rems.length === 0 ? <p className="kr-unknown">No remediation record.</p> : (
            <ul>{rems.map((r) => <li key={r.id}>{r.recommendation} — owner {r.owner ?? "not assigned"}, due {r.dueDate ? formatDate(r.dueDate) : "no due date"}, {REMEDIATION_META[r.status].label.toLowerCase()}{r.resolvedAt ? ` ${formatDate(r.resolvedAt)}` : ""}.</li>)}</ul>
          )}
        </div>
        {f.decisions.length ? (
          <div>
            <h5>Decision history</h5>
            <ul>{f.decisions.map((d, i) => <li key={i}><span className="kr-fine">{formatDateTime(d.at)} · {d.actorName}</span> — {d.summary}</li>)}</ul>
          </div>
        ) : null}
      </div>
    </article>
  );
}

export function FindingsSection({ s }: { s: S }) {
  if (s.findings.length === 0) {
    return <p className="kr-note">No findings match this report&apos;s scope and options. This is not evidence that the assessed assets are free of weaknesses; see assessment coverage.</p>;
  }
  return <>{s.findings.map((f) => <FindingCard key={f.id} f={f} s={s} />)}</>;
}

export function RemediationGroupsSection({ s }: { s: S }) {
  if (s.remediationActions.length === 0) return <p className="kr-unknown">No remediation records exist for the included findings.</p>;
  const owners = [...new Set(s.remediationActions.map((r) => r.owner ?? ""))].sort((a, b) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)));
  const title = (id: string) => s.findings.find((f) => f.id === id);
  return (
    <>
      {owners.map((owner) => (
        <div key={owner || "none"} className="kr-group">
          <h4>{owner || "No owner assigned"}</h4>
          <table className="kr-table">
            <thead><tr><th>Corrective action</th><th>Findings addressed</th><th>Due</th><th>Status</th><th>Verification</th></tr></thead>
            <tbody>
              {s.remediationActions.filter((r) => (r.owner ?? "") === owner).map((r) => (
                <tr key={r.id}>
                  <td>{r.recommendation}{r.outcome ? <div className="kr-fine">Outcome: {r.outcome}</div> : null}</td>
                  <td>{r.findingIds.map((id) => { const f = title(id); return f ? <div key={id}><a href={`#kr-${id}`}>{fid(id)}</a> {f.title} <span className="kr-fine">({f.severity}; {f.assetIdentifier})</span></div> : null; })}</td>
                  <td>{r.dueDate ? formatDate(r.dueDate) : <span className="kr-unknown">No due date</span>}</td>
                  <td><RemediationChip state={r.status} />{r.resolvedAt ? <div className="kr-fine">{formatDate(r.resolvedAt)}</div> : null}</td>
                  <td><VerificationChip state={r.verification} />{r.verificationEvidenceIds.map((id) => <div key={id} className="kr-fine"><a href={`#kr-${id}`}>{eid(id)}</a></div>)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </>
  );
}

export function EvidenceSection({ s }: { s: S }) {
  if (s.evidenceReferences.length === 0) return <p className="kr-unknown">No evidence is referenced by the included findings.</p>;
  return (
    <>
      {s.evidenceReferences.map((e) => (
        <article key={e.id} className="kr-evidence" id={`kr-${e.id}`}>
          <h4><span className="kr-id">{eid(e.id)}</span> {e.title}</h4>
          <dl className="kr-dl kr-dl--compact">
            <dt>Source</dt><dd>{e.source}</dd>
            <dt>Type / size</dt><dd>{e.mediaType} · {formatBytes(e.byteSize)}</dd>
            <dt>Original SHA-256</dt><dd className="kr-mono">{e.contentHash}</dd>
            <dt>Imported</dt><dd>{formatDateTime(e.importedAt)}</dd>
            <dt>Review / redaction</dt><dd>{titleCase(e.reviewState)} / {titleCase(e.redactionState)}</dd>
            <dt>Supports findings</dt><dd>{e.findingIds.map((id) => <a key={id} href={`#kr-${id}`} style={{ marginRight: 8 }}>{fid(id)}</a>)}</dd>
          </dl>
          {e.excerpt !== null ? (
            <>
              <p className="kr-fine">{e.representation === "redacted-derivative" ? "Approved redacted derivative" : "Approved original"} · SHA-256 <span className="kr-mono">{e.representationHash}</span></p>
              <pre className="kr-pre">{e.excerpt}</pre>
            </>
          ) : <p className="kr-note">Content withheld: {e.withheldReason}</p>}
        </article>
      ))}
    </>
  );
}

export function ListSection({ items }: { items: string[] }) {
  return <ul className="kr-list">{items.map((l, i) => <li key={i}>{l}</li>)}</ul>;
}

export function SourcesSection({ s }: { s: S }) {
  if (s.sources.length === 0) return <p className="kr-unknown">No sources recorded.</p>;
  return (
    <table className="kr-table">
      <thead><tr><th>Source</th><th>Kind</th><th>Artifact SHA-256</th><th>Recorded</th></tr></thead>
      <tbody>{s.sources.map((src) => <tr key={src.id}><td>{src.description}</td><td>{titleCase(src.kind)}</td><td className="kr-mono">{src.artifactHash ?? "—"}</td><td>{formatDateTime(src.at)}</td></tr>)}</tbody>
    </table>
  );
}
