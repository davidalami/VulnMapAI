// Engage domain contracts (hand-written reference for the standalone UI build).
//
// In the full VulnMapAI repository the authoritative definitions are the Pydantic
// contracts, from which JSON Schema and TypeScript are generated (spec section 9.1).
// Keep this file limited to erasable TypeScript syntax: it is transpiled for both
// the browser bundle and the mock Node service.

export const FORMAT_VERSION = "1.0";

export const ENTITY_KINDS = [
  "asset", "service", "technology", "endpoint",
  "observation", "finding", "evidence", "remediation",
] as const;
export type EntityKind = (typeof ENTITY_KINDS)[number];

export const SEVERITIES = ["critical", "high", "medium", "low", "informational", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const VALIDATION_STATES = ["unreviewed", "potential", "confirmed", "not-supported", "inconclusive"] as const;
export type ValidationState = (typeof VALIDATION_STATES)[number];

export const REMEDIATION_STATES = ["open", "assigned", "in-progress", "pending-verification", "resolved"] as const;
export type RemediationState = (typeof REMEDIATION_STATES)[number];

export const DISPOSITIONS = ["active", "false-positive", "accepted-risk"] as const;
export type Disposition = (typeof DISPOSITIONS)[number];

export const OBSERVATION_STATES = ["recorded", "outdated", "superseded"] as const;
export type ObservationState = (typeof OBSERVATION_STATES)[number];

export const CONFIDENCE_LEVELS = ["high", "medium", "low", "unknown"] as const;
export type Confidence = (typeof CONFIDENCE_LEVELS)[number];

export const RELEVANCE_STATES = ["unreviewed", "relevant", "not-relevant"] as const;
export type Relevance = (typeof RELEVANCE_STATES)[number];

export const EVIDENCE_REVIEW_STATES = ["unreviewed", "approved", "restricted"] as const;
export type EvidenceReviewState = (typeof EVIDENCE_REVIEW_STATES)[number];

export const REDACTION_STATES = ["none", "required", "redacted"] as const;
export type RedactionState = (typeof REDACTION_STATES)[number];

export const VERIFICATION_STATES = ["unverified", "claimed", "verified-retest"] as const;
export type VerificationState = (typeof VERIFICATION_STATES)[number];

export const RELATIONSHIPS = [
  "exposes", "observed-on", "associated-with", "describes", "supports",
  "contradicts", "references", "addressed-by", "verified-by",
] as const;
export type Relationship = (typeof RELATIONSHIPS)[number];

export interface RelationshipRule {
  label: string;
  source: readonly EntityKind[];
  target: readonly EntityKind[];
  /** Which end is the visual parent in a root-oriented layout. Semantics never change. */
  hierarchy: "forward" | "reverse";
}

/** Closed schema of directed, typed edges (spec section 4.2). */
export const RELATIONSHIP_SCHEMA: Record<Relationship, RelationshipRule> = {
  "exposes": { label: "exposes", source: ["asset", "service"], target: ["service", "endpoint"], hierarchy: "forward" },
  "observed-on": { label: "observed on", source: ["observation"], target: ["asset", "service", "endpoint", "technology"], hierarchy: "reverse" },
  "associated-with": { label: "associated with", source: ["asset", "service", "endpoint", "technology"], target: ["technology", "finding"], hierarchy: "forward" },
  "describes": { label: "describes", source: ["evidence"], target: ["asset", "service", "endpoint", "technology", "observation", "remediation"], hierarchy: "reverse" },
  "supports": { label: "supports", source: ["evidence"], target: ["finding", "observation"], hierarchy: "reverse" },
  "contradicts": { label: "contradicts", source: ["evidence"], target: ["finding", "observation"], hierarchy: "reverse" },
  "references": { label: "references", source: ["finding", "observation"], target: ["finding", "observation", "technology"], hierarchy: "forward" },
  "addressed-by": { label: "addressed by", source: ["finding"], target: ["remediation"], hierarchy: "forward" },
  "verified-by": { label: "verified by", source: ["remediation"], target: ["evidence"], hierarchy: "forward" },
};

export function isRelationshipAllowed(rel: string, source: EntityKind, target: EntityKind): boolean {
  const rule = (RELATIONSHIP_SCHEMA as Record<string, RelationshipRule | undefined>)[rel];
  return !!rule && rule.source.includes(source) && rule.target.includes(target);
}

/** Relationships an evidence item may use to attach to an entity of the given kind. */
export function evidenceRelationshipsFor(kind: EntityKind): Relationship[] {
  const out: Relationship[] = [];
  for (const rel of ["supports", "contradicts", "describes"] as const) {
    if (RELATIONSHIP_SCHEMA[rel].target.includes(kind)) out.push(rel);
  }
  return out;
}

// ---------------------------------------------------------------- roles

export const ROLES = ["operator", "reviewer", "remediation-owner", "reader", "administrator"] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  "engagement.create", "graph.read", "asset.add", "import.run", "module.run", "note.write",
  "evidence.add", "evidence.review", "evidence.redact", "evidence.read-original",
  "finding.write", "finding.review", "finding.confirm-by-decision",
  "remediation.write", "report.draft", "report.publish", "export.data",
] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  "operator": ["engagement.create", "graph.read", "asset.add", "import.run", "module.run", "note.write",
    "evidence.add", "evidence.redact", "evidence.read-original", "finding.write", "finding.review",
    "remediation.write", "report.draft", "export.data"],
  "reviewer": ["graph.read", "note.write", "evidence.review", "evidence.redact", "evidence.read-original",
    "finding.review", "finding.confirm-by-decision", "report.draft", "report.publish", "export.data"],
  "remediation-owner": ["graph.read", "note.write", "remediation.write"],
  "reader": [],
  "administrator": PERMISSIONS,
};

export interface User {
  id: string;
  name: string;
  role: Role;
}

export interface Session {
  user: User;
  permissions: Permission[];
  users: User[]; // mock only: identities the demo can switch between
}

// ---------------------------------------------------------------- engagement

export interface Engagement {
  id: string;
  name: string;
  purpose: string;
  ownerId: string;
  ownerName: string;
  scope: string[];
  windowStart: string;
  windowEnd: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  synthetic: boolean;
  /** Present on list/read responses. */
  counts?: { assets: number; findings: number; evidence: number };
  access?: "full" | "reports-only";
}

// ---------------------------------------------------------------- entities

export interface EntityMeta {
  id: string;
  engagementId: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  updatedBy: string;
}

export interface Asset extends EntityMeta {
  kind: "asset";
  identifier: string;
  identifierType: "ipv4" | "ipv6" | "hostname";
  displayName: string;
  scopeEntry: string | null;
  addedVia: "operator" | "import";
  lastObservedAt: string | null;
}

export interface Service extends EntityMeta {
  kind: "service";
  assetId: string;
  transport: "tcp" | "udp";
  port: number;
  name: string | null;
  product: string | null;
  version: string | null;
  confidence: Confidence;
  firstSeen: string;
  lastSeen: string;
}

export interface Technology extends EntityMeta {
  kind: "technology";
  assetId: string;
  name: string;
  version: string | null;
  confidence: Confidence;
  source: string;
  firstSeen: string;
  lastSeen: string;
}

export interface Endpoint extends EntityMeta {
  kind: "endpoint";
  assetId: string;
  serviceId: string;
  method: string;
  path: string;
  statusCode: number | null;
  contentLength: number | null;
  source: string;
  firstSeen: string;
  lastSeen: string;
}

export interface Observation extends EntityMeta {
  kind: "observation";
  assetId: string;
  subjectId: string;
  obsKind: string;
  title: string;
  value: Record<string, string | number | boolean | null | string[]>;
  status: ObservationState;
  relevance: Relevance;
  observedAt: string;
  importId: string | null;
  tool: string;
  artifactEvidenceId: string | null;
}

export interface Finding extends EntityMeta {
  kind: "finding";
  assetId: string;
  subjectId: string;
  title: string;
  description: string;
  impact: string;
  recommendation: string;
  limitations: string;
  severity: Severity;
  severityRationale: string;
  severitySource: string;
  cvss: { score: number; vector: string; version: string } | null;
  cve: string[];
  cwe: string[];
  /** "unknown" and "not-applicable" are distinct from an empty list. */
  cveStatus: "listed" | "not-applicable" | "unknown";
  epss: { value: number; date: string; source: string } | null;
  kev: { listed: boolean; source: string; date: string } | null;
  exposure: "internet-facing" | "internal" | "unknown";
  assetImportance: "high" | "medium" | "low" | "unknown";
  validation: ValidationState;
  validationRationale: string;
  disposition: Disposition;
  dispositionDetail: { owner: string; approver: string; expiry: string | null; compensatingControls: string } | null;
  /** Summary derived server-side from linked remediation records. */
  remediationStatus: RemediationState;
  owner: string | null;
  dueDate: string | null;
  fixedDate: string | null;
  verification: VerificationState;
  firstSeen: string;
  lastSeen: string;
  origin: "import" | "manual" | "advisory";
}

export interface Evidence extends EntityMeta {
  kind: "evidence";
  title: string;
  filename: string;
  mediaType: string;
  byteSize: number;
  contentHash: string;
  originalAt: string;
  importedAt: string;
  source: string;
  importerName: string;
  importId: string | null;
  reviewState: EvidenceReviewState;
  redaction: {
    state: RedactionState;
    note: string;
    derivativeHash: string | null;
    by: string | null;
    at: string | null;
  };
  retentionClass: string;
  limitations: string;
  available: boolean;
}

export interface Remediation extends EntityMeta {
  kind: "remediation";
  recommendation: string;
  owner: string | null;
  dueDate: string | null;
  status: RemediationState;
  resolvedAt: string | null;
  outcome: string;
  verification: VerificationState;
}

export type Entity = Asset | Service | Technology | Endpoint | Observation | Finding | Evidence | Remediation;

// ---------------------------------------------------------------- graph

export interface GraphNodeRef {
  id: string;
  engagementId: string;
  entityKind: EntityKind;
  entityId: string;
  label: string;
  revision: number;
}

/** Read-model node: the reference joined with its current domain record. */
export interface GraphNode extends GraphNodeRef {
  entity: Entity;
  noteCount: number;
}

export interface GraphEdge {
  id: string;
  engagementId: string;
  sourceNodeId: string;
  targetNodeId: string;
  relationship: Relationship;
  provenanceIds: string[];
}

export interface GraphReadModel {
  engagementId: string;
  revision: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface GraphViewState {
  engagementId: string;
  userId: string;
  positions: Record<string, { x: number; y: number }>;
  pinnedNodeIds: string[];
  collapsedNodeIds: string[];
  viewport: { x: number; y: number; zoom: number } | null;
  direction: "DOWN" | "RIGHT";
  revision: number;
  /** The layout the saved positions came from. An older value means they are laid out afresh. */
  layoutVersion?: number;
}

/** Bumped whenever the automatic layout changes shape; keep in step with `LAYOUT_VERSION`. */
export const LAYOUT_VERSION = 2;

export interface Note {
  id: string;
  nodeId: string;
  text: string;
  authorId: string;
  authorName: string;
  createdAt: string;
  updatedAt: string;
  revision: number;
}

export interface HistoryEntry {
  id: string;
  at: string;
  actorId: string;
  actorName: string;
  action: string;
  summary: string;
  entityId: string | null;
  nodeId: string | null;
  engagementRevision: number;
  outcome: "ok" | "denied" | "failed";
  details?: Record<string, unknown>;
}

export interface NodeDetail {
  node: GraphNode;
  notes: Note[];
  history: HistoryEntry[];
  /** Evidence attached to this entity, with the relationship used. */
  evidence: Array<{ nodeId: string; relationship: Relationship; evidence: Evidence }>;
  /** Immutable source observations behind the current summary. */
  observations: Observation[];
  linked: Array<{ nodeId: string; relationship: Relationship; direction: "out" | "in"; label: string; entityKind: EntityKind }>;
  /** Scan records this node's Overview shows, grouped by what they describe. */
  scan: ScanDetails;
  scope?: { entry: string | null; permitted: string[] };
}

/**
 * Scan records routed to the node an operator looks at for them. A record is never shown twice:
 * coverage is the target's, the advisory lookup and detection are the service's, and the
 * service's findings, NSE output and module candidates belong to the technology observed on it.
 */
export interface ScanDetails {
  coverage: ScanCoverage | null;
  /** One lookup outcome: the run record and the service report can state it twice. */
  advisory: ScanAdvisoryLookup[];
  /** How broad a matched advisory set is, when the CPE carried no version. */
  advisoryNotes: Array<{ note: string | null; observedAt: string | null }>;
  detection: ScanDetection[];
  nse: ScanScript[];
  candidates: ScanCandidate[];
  findings: ScanFinding[];
  discovered: string | null;
  nextStep: string | null;
}

export interface ScanCoverage {
  summary: string | null;
  portsRequested: number | null;
  portsOpen: string[];
  osMatch: string | null;
  observedAt: string | null;
  nodeId: string | null;
}

export interface ScanAdvisoryLookup {
  lookup: string | null;
  reason: string | null;
  ranking: string | null;
  observedAt: string | null;
  nodeId: string | null;
}

export interface ScanDetection {
  kind: string;
  title: string;
  value: Record<string, string | number | boolean | null | string[]>;
  observedAt: string | null;
  nodeId: string | null;
}

export interface ScanScript {
  script: string;
  output: string;
  observedAt: string | null;
  nodeId: string | null;
}

export interface ScanCandidate {
  path: string | null;
  relevance: number | null;
  versionConfirmed: boolean;
  session?: string | null;
}

export interface ScanFinding {
  findingId: string;
  nodeId: string | null;
  title: string;
  severity: Severity;
  validation: ValidationState;
  remediationStatus: RemediationState;
  cve: string[];
  origin: string | null;
}

// ---------------------------------------------------------------- imports

export type ImportStatus =
  | "pending" | "processing" | "awaiting-review" | "committing"
  | "complete" | "failed" | "canceled";

export interface ImportPlanItem {
  action: "add" | "update" | "unchanged" | "conflict";
  entityKind: EntityKind;
  label: string;
  key: string;
  detail?: string;
}

export interface ImportConflict {
  id: string;
  key: string;
  label: string;
  field: string;
  current: string;
  incoming: string;
}

export interface ImportJob {
  id: string;
  engagementId: string;
  importerId: string;
  importerName: string;
  filename: string;
  artifactHash: string | null;
  byteSize: number;
  status: ImportStatus;
  stage: string;
  progress: number;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  createdByName: string;
  format: { name: string; version: string | null; tool: string | null; toolVersion: string | null } | null;
  limitations: string[];
  warnings: string[];
  unsupported: Array<{ record: string; reason: string }>;
  plan: ImportPlanItem[];
  conflicts: ImportConflict[];
  counts: { add: number; update: number; unchanged: number; conflict: number };
  duplicateOf: string | null;
  partial: boolean;
  committedRevision: number | null;
  error: { code: string; message: string } | null;
  correlationId: string;
}

export interface ImporterInfo {
  id: string;
  name: string;
  description: string;
  accepts: string[];
  formatVersions: string;
  limitations: string[];
}

export interface FixtureInfo {
  id: string;
  title: string;
  description: string;
  importerId: string;
  filename: string;
  byteSize: number;
}

// ---------------------------------------------------------------- advisories

export interface AdvisoryReference {
  id: string;
  title: string;
  summary: string;
  attributedSeverity: Severity;
  cve: string[];
  cwe: string[];
  source: string;
  published: string;
  appliesTo: string;
  alreadyRecordedFindingId: string | null;
}

// ---------------------------------------------------------------- events

export type EngageEventType =
  | "engagement.revision" | "import.status" | "report.status"
  | "evidence.updated" | "finding.status" | "notice" | "error" | "ping";

export interface EngageEvent<P = Record<string, unknown>> {
  engagementId: string;
  seq: number;
  revision: number;
  type: EngageEventType;
  at: string;
  payload: P;
}

// ---------------------------------------------------------------- reports

export type ReportSectionType =
  | "summary" | "narrative" | "scope-coverage" | "methodology" | "severity-distribution"
  | "validation-distribution" | "remediation-metrics" | "baseline-comparison" | "top-risks"
  | "asset-inventory" | "finding-details" | "remediation-groups" | "evidence-appendix"
  | "graph-snapshot" | "limitations" | "sources";

export interface ReportTemplate {
  id: string;
  version: string;
  name: string;
  audience: string;
  description: string;
  requiresSingleFinding: boolean;
  /** Declarative, closed list of known section types. No expressions. */
  sections: Array<{ type: ReportSectionType; title: string; optionalBy?: "graph" | "evidenceAppendix" | "inventory" | "remediation" }>;
  outputs: Array<"html" | "pdf" | "json" | "csv">;
}

export interface ReportOptions {
  templateId: string;
  title: string;
  audience: string;
  brief: string;
  scope: { mode: "all" | "selected"; assetIds: string[]; findingIds: string[] };
  severities: Severity[];
  validation: ValidationState[];
  remediation: RemediationState[];
  include: { graph: boolean; evidenceAppendix: boolean; inventory: boolean; remediation: boolean };
  redaction: "approved-derivatives-only" | "metadata-only";
  baselineReportId: string | null;
}

export interface SnapshotAsset {
  id: string;
  identifier: string;
  identifierType: string;
  displayName: string;
  scopeEntry: string | null;
  services: Array<{ id: string; transport: string; port: number; name: string | null; product: string | null; version: string | null; confidence: string }>;
  technologies: Array<{ id: string; name: string; version: string | null; confidence: string }>;
  endpointCount: number;
  observationCount: number;
  findingIds: string[];
  lastObservedAt: string | null;
}

export interface SnapshotFinding {
  id: string;
  title: string;
  description: string;
  impact: string;
  recommendation: string;
  limitations: string;
  severity: Severity;
  severityRationale: string;
  severitySource: string;
  cvss: Finding["cvss"];
  cve: string[];
  cwe: string[];
  cveStatus: Finding["cveStatus"];
  epss: Finding["epss"];
  kev: Finding["kev"];
  exposure: Finding["exposure"];
  assetImportance: Finding["assetImportance"];
  validation: ValidationState;
  validationRationale: string;
  disposition: Disposition;
  dispositionDetail: Finding["dispositionDetail"];
  remediationStatus: RemediationState;
  owner: string | null;
  dueDate: string | null;
  fixedDate: string | null;
  verification: VerificationState;
  firstSeen: string;
  lastSeen: string;
  assetId: string;
  assetIdentifier: string;
  affected: string;
  evidenceIds: string[];
  contradictingEvidenceIds: string[];
  remediationIds: string[];
  entityRevision: number;
  decisions: Array<{ at: string; actorName: string; summary: string }>;
}

export interface SnapshotEvidence {
  id: string;
  title: string;
  mediaType: string;
  byteSize: number;
  contentHash: string;
  source: string;
  importedAt: string;
  reviewState: EvidenceReviewState;
  redactionState: RedactionState;
  /** Which representation the excerpt comes from; null when withheld. */
  representation: "original" | "redacted-derivative" | null;
  representationHash: string | null;
  excerpt: string | null;
  withheldReason: string | null;
  findingIds: string[];
}

export interface SnapshotRemediation {
  id: string;
  recommendation: string;
  owner: string | null;
  dueDate: string | null;
  status: RemediationState;
  resolvedAt: string | null;
  outcome: string;
  verification: VerificationState;
  findingIds: string[];
  verificationEvidenceIds: string[];
}

export interface GraphSnapshot {
  nodes: Array<{ id: string; kind: EntityKind; label: string; sublabel: string; severity: Severity | null; x: number; y: number }>;
  edges: Array<{ source: string; target: string; relationship: Relationship }>;
  totalNodes: number;
  hiddenNodes: number;
  note: string;
}

export interface CoverageRecord {
  scopeEntries: string[];
  assetsInEngagement: number;
  assetsIncluded: number;
  assetsWithObservations: number;
  assetsWithoutObservations: string[];
  importCount: number;
  window: { start: string; end: string };
  statement: string;
}

export interface SecuritySummary {
  modelVersion: string;
  referenceTime: string;
  findingCount: number;
  bySeverity: Record<Severity, number>;
  byValidation: Record<ValidationState, number>;
  byDisposition: Record<Disposition, number>;
  byRemediationStatus: Record<RemediationState, number>;
  applicable: number;
  open: number;
  resolved: number;
  openHighCritical: number;
  openOverdue: { count: number; openWithDueDate: number; openWithoutDueDate: number };
  onTimeRemediation: { onTime: number; eligible: number; rate: number | null };
  timeToRemediation: {
    unit: "days"; sampleSize: number; median: number | null; mean: number | null; min: number | null; max: number | null;
  };
  changes: null | {
    baselineReportId: string; baselineCreatedAt: string;
    added: string[]; fixed: string[]; reopened: string[]; unchanged: string[]; notInCurrentScope: string[];
  };
  topRisks: Array<{
    findingId: string; title: string; severity: Severity; validation: ValidationState;
    kev: "listed" | "not-listed" | "unknown"; epss: { value: number; date: string } | null;
    exposure: string; assetImportance: string; ageDays: number | null; affected: string;
  }>;
  definitions: Record<string, string>;
}

export interface FindingsReportSnapshot {
  formatVersion: string;
  reportId: string;
  engagementId: string;
  engagementName: string;
  engagementRevision: number;
  templateId: string;
  templateVersion: string;
  title: string;
  audience: string;
  createdAt: string;
  author: { id: string; name: string };
  options: ReportOptions;
  scope: { mode: "all" | "selected"; permitted: string[]; purpose: string; window: { start: string; end: string }; includedAssets: string[] };
  exclusions: Array<{ what: string; count: number; reason: string }>;
  methodology: string[];
  assessmentCoverage: CoverageRecord;
  assets: SnapshotAsset[];
  findings: SnapshotFinding[];
  evidenceReferences: SnapshotEvidence[];
  remediationActions: SnapshotRemediation[];
  graphSnapshotReference: GraphSnapshot | null;
  deterministicSummary: SecuritySummary;
  limitations: string[];
  sources: Array<{ id: string; kind: string; description: string; artifactHash: string | null; at: string }>;
  generationMetadata: {
    generator: string; rendererVersion: string; modelVersion: string; generatedAt: string;
    snapshotHash: string; idempotencyKey: string | null; correlationId: string;
  };
}

export type ReportStatus = "generating" | "draft" | "in-review" | "published" | "failed" | "canceled";

export interface ReportRecord {
  id: string;
  lineId: string;
  version: number;
  engagementId: string;
  status: ReportStatus;
  title: string;
  templateId: string;
  templateVersion: string;
  audience: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  createdByName: string;
  revision: number;
  progress: number;
  stage: string;
  engagementRevision: number | null;
  reviewedNarrative: string;
  narrativeEditedBy: string | null;
  reviewRequestedBy: string | null;
  publishedAt: string | null;
  publishedBy: string | null;
  publishedByName: string | null;
  contentHash: string | null;
  error: { code: string; message: string } | null;
  snapshot?: FindingsReportSnapshot | null;
}

export interface ApiErrorBody {
  error: { code: string; message: string; details?: Record<string, unknown> };
}
