// Findings report: template-driven rendering of an immutable snapshot, plus the
// full-page view used for printing to PDF and standalone HTML export.

import { useEffect, useState, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReportRecord, ReportSectionType, ReportTemplate } from "../../shared/contracts.ts";
import { api, download, saveBlob } from "../api.ts";
import { useApp } from "../app-store.ts";
import { formatDateTime, titleCase } from "../format.ts";
import { Button, Chip, ErrorBanner, Loading, toast } from "../ui.tsx";
import {
  BaselineSection, EvidenceSection, ExclusionsBlock, FindingsSection, GraphSection, InventorySection, ListSection, NarrativeSection,
  RemediationGroupsSection, RemediationMetricsSection, ScopeSection, SeveritySection, SourcesSection, SummarySection, TopRisksSection, ValidationSection,
} from "./report-parts.tsx";

export function statusChip(record: ReportRecord) {
  switch (record.status) {
    case "published": return <Chip tone="resolved" icon="check">Published v{record.version}</Chip>;
    case "in-review": return <Chip tone="warn" icon="eye">In review · v{record.version}</Chip>;
    case "draft": return <Chip icon="note">Draft · v{record.version}</Chip>;
    case "generating": return <Chip tone="accent" icon="refresh">Generating</Chip>;
    case "failed": return <Chip tone="danger" icon="alert">Failed</Chip>;
    default: return <Chip icon="state-no">{titleCase(record.status)}</Chip>;
  }
}

/**
 * Renders one report version. Pure: the same record and template always give the same output.
 *
 * `inApp` decides what a contents link does. In the workspace the hash is the route, so writing
 * `#kr-sec-...` would make the shell's hashchange handler read that fragment as an engagement id
 * and navigate away from the report. Inside the app a click scrolls instead; the standalone
 * export keeps real anchors, because there the hash means nothing else.
 */
export function FindingsReport({ record, template, inApp = false }: {
  record: ReportRecord; template: ReportTemplate; inApp?: boolean;
}) {
  const s = record.snapshot;
  if (!s) return null;
  const render: Record<ReportSectionType, () => ReactNode> = {
    "summary": () => <><SummarySection s={s} /><ExclusionsBlock s={s} /></>,
    "narrative": () => <NarrativeSection record={record} />,
    "scope-coverage": () => <ScopeSection s={s} />,
    "methodology": () => <ListSection items={s.methodology} />,
    "severity-distribution": () => <SeveritySection s={s} />,
    "validation-distribution": () => <ValidationSection s={s} />,
    "remediation-metrics": () => <RemediationMetricsSection s={s} />,
    "baseline-comparison": () => (s.deterministicSummary.changes ? <BaselineSection s={s} /> : null),
    "top-risks": () => <TopRisksSection s={s} />,
    "asset-inventory": () => <InventorySection s={s} />,
    "graph-snapshot": () => (s.graphSnapshotReference ? <GraphSection s={s} /> : null),
    "finding-details": () => <FindingsSection s={s} />,
    "remediation-groups": () => <RemediationGroupsSection s={s} />,
    "evidence-appendix": () => <EvidenceSection s={s} />,
    "limitations": () => <ListSection items={s.limitations} />,
    "sources": () => <SourcesSection s={s} />,
  };
  const sections = template.sections
    .filter((sec) => !sec.optionalBy || s.options.include[sec.optionalBy])
    .map((sec) => ({ ...sec, body: render[sec.type]() }))
    .filter((sec) => sec.body !== null);
  const hasSummary = sections.some((sec) => sec.type === "summary");

  return (
    <article className="kr-report">
      {record.status !== "published" ? <div className="kr-draft" role="note">Draft — not approved for distribution</div> : null}
      <header className="kr-cover">
        <p className="kr-eyebrow">{template.name} · template v{s.templateVersion}</p>
        <h1>{s.title}</h1>
        <p className="kr-lede">{s.engagementName}</p>
        <dl className="kr-meta">
          <div><dt>Audience</dt><dd>{s.audience}</dd></div>
          <div><dt>Status</dt><dd>{record.status === "published" ? `Published v${record.version}` : `${titleCase(record.status)} v${record.version}`}</dd></div>
          <div><dt>Snapshot</dt><dd>Engagement revision {s.engagementRevision}, {formatDateTime(s.createdAt)}</dd></div>
          <div><dt>Prepared by</dt><dd>{s.author.name}</dd></div>
          {record.status === "published" ? <div><dt>Approved by</dt><dd>{record.publishedByName}, {formatDateTime(record.publishedAt)}</dd></div> : null}
          <div><dt>Report ID</dt><dd className="kr-mono">{s.reportId}</dd></div>
        </dl>
      </header>
      {sections.length > 4 ? (
        <nav className="kr-toc" aria-label="Contents">
          <h2>Contents</h2>
          <ol>{sections.map((sec, i) => (
            <li key={sec.type}>
              <a
                href={`#kr-sec-${sec.type}`}
                onClick={(event) => {
                  if (!inApp) return;
                  // Keep the route hash intact; scroll to the section instead.
                  event.preventDefault();
                  document.getElementById(`kr-sec-${sec.type}`)
                    ?.scrollIntoView({ behavior: "smooth", block: "start" });
                }}
              >{i + 1}. {sec.title}</a>
            </li>
          ))}</ol>
        </nav>
      ) : null}
      {sections.map((sec, i) => (
        <section key={sec.type} className={`kr-section kr-section--${sec.type}`} id={`kr-sec-${sec.type}`}>
          <h2><span className="kr-secnum">{i + 1}</span>{sec.title}</h2>
          {sec.body}
        </section>
      ))}
      {!hasSummary ? <ExclusionsBlock s={s} /> : null}
      <footer className="kr-footer">
        <p>Generated by {s.generationMetadata.generator} · {s.generationMetadata.rendererVersion} · {s.generationMetadata.modelVersion}</p>
        <p className="kr-mono">snapshot sha256 {s.generationMetadata.snapshotHash}</p>
        {record.contentHash ? <p className="kr-mono">published content sha256 {record.contentHash}</p> : null}
        <p>Every figure in this report is calculated from the snapshot above. Findings that are potential or unreviewed are not confirmed.</p>
      </footer>
    </article>
  );
}

/** Self-contained HTML: styles inlined, no scripts, no remote requests. */
export async function exportStandaloneHtml(record: ReportRecord, template: ReportTemplate): Promise<void> {
  const css = await (await fetch("/assets/app.css")).text();
  const body = renderToStaticMarkup(<FindingsReport record={record} template={template} />);
  const escape = (t: string) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const html = `<!doctype html>
<html lang="en" data-theme="light" data-sds-mode="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>${escape(record.title)} — v${record.version}</title>
<style>${css.replace(/<\/style/gi, "<\\/style")}</style>
<style>${pageRule(record)}</style>
</head>
<body class="kr-page-body"><div class="kr-page">${body}</div></body>
</html>`;
  saveBlob(new Blob([html], { type: "text/html" }), `${record.title.replace(/[^\w.-]+/g, "_").slice(0, 60)}_v${record.version}.html`);
}

const cssString = (text: string) => `"${text.replace(/[\\"\n\r]/g, " ").slice(0, 90)}"`;

/** Repeated page header and page numbering for print (CSS paged media). */
function pageRule(record: ReportRecord): string {
  const state = record.status === "published" ? `Published v${record.version}` : `DRAFT v${record.version}`;
  return `@page { size: A4; margin: 20mm 15mm 18mm;
  @top-left { content: ${cssString(record.title)}; font: 9pt system-ui, sans-serif; color: #555; }
  @top-right { content: ${cssString(state)}; font: 9pt system-ui, sans-serif; color: #555; }
  @bottom-left { content: ${cssString(`Report ${record.id}`)}; font: 8pt ui-monospace, monospace; color: #777; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 9pt system-ui, sans-serif; color: #555; } }`;
}

export function ReportPage({ engagementId, reportId }: { engagementId: string; reportId: string }) {
  const templates = useApp((s) => s.templates);
  const [record, setRecord] = useState<ReportRecord | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const load = () => { setError(null); api.report(engagementId, reportId).then(setRecord, setError); };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [engagementId, reportId]);
  useEffect(() => { if (record) document.title = `${record.title} — v${record.version}`; return () => { document.title = "VulnMapAI — Engage"; }; }, [record]);

  const template = record ? templates.find((t) => t.id === record.templateId) : null;
  const act = async (fn: () => Promise<void>) => { setBusy(true); try { await fn(); } catch (err) { toast.error(err); } finally { setBusy(false); } };

  return (
    // The report page is pinned to the light mode: it is what gets printed.
    <div className="kr-page-body" data-theme="light" data-sds-mode="light">
      {record ? <style>{pageRule(record)}</style> : null}
      <div className="kr-toolbar" role="toolbar" aria-label="Report actions">
        <a className="kit-btn" href={`#/engage/${engagementId}`}>Back to engagement</a>
        <span className="kit-grow" />
        {record ? statusChip(record) : null}
        <Button icon="print" variant="primary" disabled={!record?.snapshot} onClick={() => window.print()}>Print / Save as PDF</Button>
        <Button icon="download" busy={busy} disabled={!record?.snapshot || !template} onClick={() => act(() => exportStandaloneHtml(record!, template!))}>HTML</Button>
        <Button icon="download" busy={busy} disabled={!record?.snapshot} onClick={() => act(() => download(api.reportExportUrl(engagementId, reportId, "json")))}>JSON</Button>
        {template?.outputs.includes("csv") ? <Button icon="download" busy={busy} disabled={!record?.snapshot} onClick={() => act(() => download(api.reportExportUrl(engagementId, reportId, "csv")))}>CSV</Button> : null}
      </div>
      <div className="kr-page">
        {error ? <ErrorBanner error={error} onRetry={load} /> : null}
        {!record && !error ? <Loading label="Loading report…" /> : null}
        {record && !record.snapshot ? <p className="kit-secondary">This report has no snapshot yet ({record.status}).</p> : null}
        {record && template ? <FindingsReport record={record} template={template} inApp /> : null}
      </div>
    </div>
  );
}
