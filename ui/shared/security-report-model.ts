// Single authoritative security-report calculation module (spec section 12.4).
// Renderers, dashboards and narrative helpers consume this output; none of them
// recompute figures. Missing data is reported as unknown (null), never as zero.

import type {
  Disposition, RemediationState, SecuritySummary, Severity, SnapshotFinding, ValidationState,
} from "./contracts.ts";

export const MODEL_VERSION = "security-report-model/1.0.0";

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "informational", "unknown"];
const VALIDATION_ORDER: ValidationState[] = ["confirmed", "potential", "unreviewed", "inconclusive", "not-supported"];
const DAY_MS = 86_400_000;

export const METRIC_DEFINITIONS: Record<string, string> = {
  findingCount: "Distinct finding records included in the snapshot after scope and filter options.",
  applicable: "Included findings with disposition active and validation other than not supported.",
  open: "Applicable findings whose remediation status is not resolved at the reference time.",
  resolved: "Applicable findings whose remediation status is resolved at the reference time.",
  openOverdue: "Open findings with a due date earlier than the reference time. Open findings without a due date are counted separately, not treated as on time.",
  onTimeRemediation: "Resolved applicable findings with both a due date and a fixed date, fixed on or before the due date, divided by all such findings. Undefined when there are none.",
  timeToRemediation: "Days between first seen and fixed date for resolved applicable findings that record both. Reported with sample size.",
  changes: "Compared with the selected baseline report snapshot by stable finding ID. Added: absent from baseline. Fixed: open in baseline, resolved now. Reopened: resolved in baseline, open now.",
  topRisks: "Open findings ordered by severity, then KEV listing, validation state, EPSS and age. No composite score is calculated.",
  coverage: "Coverage lists what was in scope and what has recorded observations. Zero findings does not imply complete coverage.",
};

function zero<K extends string>(keys: readonly K[]): Record<K, number> {
  const out = {} as Record<K, number>;
  for (const k of keys) out[k] = 0;
  return out;
}

function time(value: string | null | undefined): number | null {
  if (!value) return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : t;
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

export function isApplicable(f: Pick<SnapshotFinding, "disposition" | "validation">): boolean {
  return f.disposition === "active" && f.validation !== "not-supported";
}

export function isOpen(f: Pick<SnapshotFinding, "disposition" | "validation" | "remediationStatus">): boolean {
  return isApplicable(f) && f.remediationStatus !== "resolved";
}

export function isResolved(f: Pick<SnapshotFinding, "disposition" | "validation" | "remediationStatus">): boolean {
  return isApplicable(f) && f.remediationStatus === "resolved";
}

export interface BaselineInput {
  reportId: string;
  createdAt: string;
  findings: Array<Pick<SnapshotFinding, "id" | "disposition" | "validation" | "remediationStatus">>;
}

export interface SummaryInput {
  findings: SnapshotFinding[];
  referenceTime: string;
  baseline?: BaselineInput | null;
  topRiskLimit?: number;
}

export function computeSecuritySummary(input: SummaryInput): SecuritySummary {
  const ref = Date.parse(input.referenceTime);
  // Count distinct records only.
  const byId = new Map<string, SnapshotFinding>();
  for (const f of input.findings) if (!byId.has(f.id)) byId.set(f.id, f);
  const findings = [...byId.values()];

  const bySeverity = zero<Severity>(SEVERITY_ORDER);
  const byValidation = zero<ValidationState>(["unreviewed", "potential", "confirmed", "not-supported", "inconclusive"]);
  const byDisposition = zero<Disposition>(["active", "false-positive", "accepted-risk"]);
  const byRemediationStatus = zero<RemediationState>(["open", "assigned", "in-progress", "pending-verification", "resolved"]);

  let applicable = 0, open = 0, resolved = 0, openHighCritical = 0;
  let overdue = 0, openWithDue = 0, openWithoutDue = 0;
  let onTime = 0, eligible = 0;
  const durations: number[] = [];

  for (const f of findings) {
    bySeverity[SEVERITY_ORDER.includes(f.severity) ? f.severity : "unknown"]++;
    if (f.validation in byValidation) byValidation[f.validation]++;
    if (f.disposition in byDisposition) byDisposition[f.disposition]++;
    if (!isApplicable(f)) continue;
    applicable++;
    if (f.remediationStatus in byRemediationStatus) byRemediationStatus[f.remediationStatus]++;
    const due = time(f.dueDate);
    if (f.remediationStatus === "resolved") {
      resolved++;
      const fixed = time(f.fixedDate);
      if (due !== null && fixed !== null) {
        eligible++;
        if (fixed <= due) onTime++;
      }
      const first = time(f.firstSeen);
      if (first !== null && fixed !== null && fixed >= first) durations.push((fixed - first) / DAY_MS);
    } else {
      open++;
      if (f.severity === "critical" || f.severity === "high") openHighCritical++;
      if (due === null) openWithoutDue++;
      else {
        openWithDue++;
        if (due < ref) overdue++;
      }
    }
  }

  durations.sort((a, b) => a - b);
  const n = durations.length;
  const median = n === 0 ? null : n % 2 ? durations[(n - 1) / 2] : (durations[n / 2 - 1] + durations[n / 2]) / 2;

  let changes: SecuritySummary["changes"] = null;
  if (input.baseline) {
    const base = new Map(input.baseline.findings.map((b) => [b.id, b]));
    const added: string[] = [], fixed: string[] = [], reopened: string[] = [], unchanged: string[] = [];
    for (const f of findings) {
      const b = base.get(f.id);
      if (!b) added.push(f.id);
      else if (isOpen(b) && isResolved(f)) fixed.push(f.id);
      else if (isResolved(b) && isOpen(f)) reopened.push(f.id);
      else unchanged.push(f.id);
    }
    const notInCurrentScope = [...base.keys()].filter((id) => !byId.has(id));
    changes = {
      baselineReportId: input.baseline.reportId, baselineCreatedAt: input.baseline.createdAt,
      added, fixed, reopened, unchanged, notInCurrentScope,
    };
  }

  const kevRank = (f: SnapshotFinding) => (f.kev ? (f.kev.listed ? 0 : 2) : 1);
  const topRisks = findings
    .filter(isOpen)
    .sort((a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
      || kevRank(a) - kevRank(b)
      || VALIDATION_ORDER.indexOf(a.validation) - VALIDATION_ORDER.indexOf(b.validation)
      || (b.epss ? b.epss.value : -1) - (a.epss ? a.epss.value : -1)
      || (time(a.firstSeen) ?? Infinity) - (time(b.firstSeen) ?? Infinity)
      || a.id.localeCompare(b.id))
    .slice(0, input.topRiskLimit ?? 5)
    .map((f) => {
      const first = time(f.firstSeen);
      return {
        findingId: f.id, title: f.title, severity: f.severity, validation: f.validation,
        kev: (f.kev ? (f.kev.listed ? "listed" : "not-listed") : "unknown") as "listed" | "not-listed" | "unknown",
        epss: f.epss ? { value: f.epss.value, date: f.epss.date } : null,
        exposure: f.exposure, assetImportance: f.assetImportance,
        ageDays: first === null ? null : Math.max(0, Math.floor((ref - first) / DAY_MS)),
        affected: f.affected,
      };
    });

  return {
    modelVersion: MODEL_VERSION,
    referenceTime: input.referenceTime,
    findingCount: findings.length,
    bySeverity, byValidation, byDisposition, byRemediationStatus,
    applicable, open, resolved, openHighCritical,
    openOverdue: { count: overdue, openWithDueDate: openWithDue, openWithoutDueDate: openWithoutDue },
    onTimeRemediation: { onTime, eligible, rate: eligible === 0 ? null : onTime / eligible },
    timeToRemediation: {
      unit: "days", sampleSize: n,
      median: median === null ? null : round1(median),
      mean: n === 0 ? null : round1(durations.reduce((a, b) => a + b, 0) / n),
      min: n === 0 ? null : round1(durations[0]),
      max: n === 0 ? null : round1(durations[n - 1]),
    },
    changes, topRisks,
    definitions: METRIC_DEFINITIONS,
  };
}

/** Deterministic plain-language sentences built only from computed figures. */
export function summarySentences(s: SecuritySummary): string[] {
  const out: string[] = [];
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
  if (s.findingCount === 0) {
    out.push("No finding records are included in this snapshot. This does not establish that the assessed assets are free of weaknesses; see assessment coverage.");
    return out;
  }
  const sev = (["critical", "high", "medium", "low", "informational", "unknown"] as Severity[])
    .filter((k) => s.bySeverity[k] > 0).map((k) => `${s.bySeverity[k]} ${k}`).join(", ");
  out.push(`The snapshot includes ${plural(s.findingCount, "finding record")} (${sev}).`);
  out.push(`${s.byValidation.confirmed} confirmed, ${s.byValidation.potential} potential, ${s.byValidation.unreviewed} unreviewed, ${s.byValidation.inconclusive} inconclusive and ${s.byValidation["not-supported"]} not supported.`);
  out.push(`${plural(s.open, "applicable finding")} remain open and ${s.resolved} ${s.resolved === 1 ? "is" : "are"} resolved; ${s.openHighCritical} open ${s.openHighCritical === 1 ? "finding is" : "findings are"} rated high or critical.`);
  const rate = s.onTimeRemediation.rate === null
    ? "the on-time remediation rate is undefined (no resolved finding has both a due date and a fixed date)"
    : `${s.onTimeRemediation.onTime} of ${s.onTimeRemediation.eligible} eligible resolved findings were fixed by their due date`;
  out.push(`${plural(s.openOverdue.count, "open finding")} ${s.openOverdue.count === 1 ? "is" : "are"} past due and ${s.openOverdue.openWithoutDueDate} open ${s.openOverdue.openWithoutDueDate === 1 ? "finding has" : "findings have"} no due date; ${rate}.`);
  if (s.byDisposition["false-positive"] || s.byDisposition["accepted-risk"]) {
    out.push(`${s.byDisposition["false-positive"]} recorded as false positive and ${s.byDisposition["accepted-risk"]} as accepted risk.`);
  }
  return out;
}
