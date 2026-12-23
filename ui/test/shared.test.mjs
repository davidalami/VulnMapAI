// Pure-function tests: identifiers and scope, graph read model, deterministic report metrics.
import assert from "node:assert/strict";
import { test } from "node:test";
import { isRelationshipAllowed, RELATIONSHIP_SCHEMA, ROLE_PERMISSIONS } from "../dist/shared/contracts.mjs";
import { matchScope, parseIdentifier, parseScopeEntry, splitIdentifiers } from "../dist/shared/identifiers.mjs";
import { computeSecuritySummary, summarySentences } from "../dist/shared/security-report-model.mjs";
import { computeHierarchy, computeVisibility, DEFAULT_FILTERS, descendants, searchNodes } from "../dist/shared/graph-model.mjs";

test("identifiers: valid addresses and hostnames are normalized", () => {
  assert.deepEqual(parseIdentifier(" 192.0.2.10 "), { ok: true, type: "ipv4", canonical: "192.0.2.10" });
  assert.deepEqual(parseIdentifier("2001:DB8:0:0::1"), { ok: true, type: "ipv6", canonical: "2001:db8::1" });
  assert.deepEqual(parseIdentifier("Portal.Example.TEST."), { ok: true, type: "hostname", canonical: "portal.example.test" });
});

test("identifiers: malformed input is rejected with a reason", () => {
  for (const bad of ["", "256.1.1.1", "192.0.2.010", "http://192.0.2.1", "192.0.2.1/24", "192.0.2.1:80", "a b", "-bad.example", "1.2.3", "::g", "host/path"]) {
    const r = parseIdentifier(bad);
    assert.equal(r.ok, false, `expected "${bad}" to be rejected`);
    assert.ok(r.reason.length > 0);
  }
});

test("scope: CIDR, exact and wildcard entries", () => {
  const scope = ["192.0.2.0/24", "2001:db8::/32", "*.example.test", "single.example.org"];
  assert.equal(matchScope("192.0.2.200", scope), "192.0.2.0/24");
  assert.equal(matchScope("192.0.3.1", scope), null);
  assert.equal(matchScope("2001:db8:1::5", scope), "2001:db8::/32");
  assert.equal(matchScope("2001:db9::5", scope), null);
  assert.equal(matchScope("app.example.test", scope), "*.example.test");
  assert.equal(matchScope("example.test", scope), null);
  assert.equal(matchScope("single.example.org", scope), "single.example.org");
  assert.equal(parseScopeEntry("192.0.2.0/33").ok, false);
  assert.deepEqual(splitIdentifiers("a, b\n c;d"), ["a", "b", "c", "d"]);
});

test("relationship schema is closed and typed", () => {
  assert.equal(isRelationshipAllowed("exposes", "asset", "service"), true);
  assert.equal(isRelationshipAllowed("exposes", "finding", "service"), false);
  assert.equal(isRelationshipAllowed("supports", "evidence", "finding"), true);
  assert.equal(isRelationshipAllowed("supports", "finding", "evidence"), false);
  assert.equal(isRelationshipAllowed("executes", "asset", "service"), false);
  assert.equal(Object.keys(RELATIONSHIP_SCHEMA).length, 9);
});

test("roles: publishing is separate from drafting; readers hold no permissions", () => {
  assert.ok(ROLE_PERMISSIONS.operator.includes("report.draft"));
  assert.ok(!ROLE_PERMISSIONS.operator.includes("report.publish"));
  assert.ok(ROLE_PERMISSIONS.reviewer.includes("report.publish"));
  assert.equal(ROLE_PERMISSIONS.reader.length, 0);
});

// ---------------------------------------------------------------- graph model

const node = (id, kind, label, entity = {}) => ({ id, engagementId: "e", entityKind: kind, entityId: `ent_${id}`, label, revision: 1, noteCount: 0, entity: { kind, id: `ent_${id}`, ...entity } });
const edge = (id, s, t, rel) => ({ id, engagementId: "e", sourceNodeId: s, targetNodeId: t, relationship: rel, provenanceIds: [] });
const nodes = [
  node("a", "asset", "192.0.2.10", { identifier: "192.0.2.10" }),
  node("b", "asset", "192.0.2.20", { identifier: "192.0.2.20" }),
  node("s", "service", "80/TCP", { assetId: "ent_a", port: 80, transport: "tcp", product: "nginx" }),
  node("f", "finding", "Outdated component", { assetId: "ent_a", severity: "high", validation: "potential", remediationStatus: "open", cve: ["CVE-2099-10001"], cwe: [] }),
  node("e", "evidence", "Banner", { title: "Banner", contentHash: "abc" }),
  node("o", "observation", "Cert", { assetId: "ent_a", title: "Cert", obsKind: "certificate", tool: "t" }),
];
const edges = [edge("1", "a", "s", "exposes"), edge("2", "s", "f", "associated-with"), edge("3", "e", "f", "supports"), edge("4", "o", "s", "observed-on")];

test("hierarchy: reversed relationships still hang below their subject; multiple roots are kept", () => {
  const h = computeHierarchy(nodes, edges);
  assert.deepEqual(h.roots, ["a", "b"]);
  assert.equal(h.parent.get("e"), "f", "evidence is laid out under the finding it supports");
  assert.equal(h.parent.get("o"), "s", "observation is laid out under the service it was observed on");
  assert.deepEqual(descendants(h, "a").sort(), ["e", "f", "o", "s"]);
  assert.notEqual(h.component.get("a"), h.component.get("b"));
  assert.equal(h.componentCount, 2);
});

test("visibility: collapsing and filtering hide nodes without removing data", () => {
  const h = computeHierarchy(nodes, edges);
  const collapsed = computeVisibility(nodes, h, ["s"], DEFAULT_FILTERS);
  assert.equal(collapsed.hiddenChildren.get("s"), 3);
  assert.deepEqual([...collapsed.visible].sort(), ["a", "b", "s"]);
  const filtered = computeVisibility(nodes, h, [], { ...DEFAULT_FILTERS, severities: ["low"] });
  assert.ok(filtered.hiddenByFilter.has("f"));
  assert.ok(filtered.visible.has("e"), "non-finding entities are unaffected by a severity filter");
  assert.equal(nodes.length, 6, "the node list itself is untouched");
});

test("search: label, identifier, owning asset, finding title and references", () => {
  assert.deepEqual(searchNodes(nodes, "cve-2099").map((n) => n.id), ["f"]);
  assert.deepEqual(searchNodes(nodes, "nginx").map((n) => n.id), ["s"]);
  assert.deepEqual(searchNodes(nodes, "192.0.2.10 finding").map((n) => n.id), ["f"], "terms are combined; asset identifier matches owned entities");
  assert.deepEqual(searchNodes(nodes, "   "), []);
});

// ---------------------------------------------------------------- report model

const day = 86_400_000;
const ref = "2026-12-20T12:00:00.000Z";
const at = (d) => new Date(Date.parse(ref) + d * day).toISOString();
const finding = (id, over = {}) => ({
  id, title: id, severity: "medium", validation: "confirmed", disposition: "active", remediationStatus: "open",
  firstSeen: at(-10), dueDate: null, fixedDate: null, kev: null, epss: null, exposure: "unknown", assetImportance: "unknown", affected: "x", ...over,
});

test("report model: empty input yields zeros for counts and unknown (null) for rates", () => {
  const s = computeSecuritySummary({ findings: [], referenceTime: ref });
  assert.equal(s.findingCount, 0);
  assert.equal(s.onTimeRemediation.rate, null, "no denominator means undefined, not 0% or 100%");
  assert.equal(s.timeToRemediation.median, null);
  assert.equal(s.timeToRemediation.unit, "days");
  assert.equal(s.changes, null);
  assert.match(summarySentences(s)[0], /does not establish/);
});

test("report model: counts are per distinct record and dimensions are independent", () => {
  const s = computeSecuritySummary({
    referenceTime: ref,
    findings: [
      finding("f1", { severity: "critical", validation: "unreviewed" }),
      finding("f1", { severity: "critical", validation: "unreviewed" }), // duplicate record must not double count
      finding("f2", { severity: "high", validation: "potential", dueDate: at(-1) }),
      finding("f3", { severity: "low", remediationStatus: "resolved", dueDate: at(-2), fixedDate: at(-3), firstSeen: at(-9) }),
      finding("f4", { severity: "low", remediationStatus: "resolved", dueDate: at(-5), fixedDate: at(-4), firstSeen: at(-8) }),
      finding("f5", { severity: "bogus", disposition: "false-positive" }),
      finding("f6", { validation: "not-supported" }),
      finding("f7", { disposition: "accepted-risk", dueDate: at(-30) }),
      finding("f8", { remediationStatus: "resolved" }), // resolved without dates: not eligible for the rate
    ],
  });
  assert.equal(s.findingCount, 8);
  assert.equal(s.bySeverity.critical, 1);
  assert.equal(s.bySeverity.unknown, 1, "unrecognized severity lands in the unknown bucket");
  assert.deepEqual([s.byValidation.unreviewed, s.byValidation.potential, s.byValidation.confirmed, s.byValidation["not-supported"]], [1, 1, 5, 1]);
  assert.equal(s.applicable, 5, "false positive, accepted risk and not-supported are not applicable");
  assert.equal(s.open, 2);
  assert.equal(s.resolved, 3);
  assert.equal(s.openHighCritical, 2);
  assert.deepEqual(s.openOverdue, { count: 1, openWithDueDate: 1, openWithoutDueDate: 1 });
  assert.deepEqual(s.onTimeRemediation, { onTime: 1, eligible: 2, rate: 0.5 });
  assert.equal(s.timeToRemediation.sampleSize, 2);
  assert.equal(s.timeToRemediation.median, 5);
  assert.deepEqual(s.topRisks.map((r) => r.findingId), ["f1", "f2"], "ordered by severity; only open findings");
  assert.equal(s.topRisks[0].kev, "unknown", "missing KEV data is unknown, not 'not listed'");
  assert.equal(s.topRisks[0].ageDays, 10);
});

test("report model: baseline comparison by stable finding id", () => {
  const baseline = { reportId: "r0", createdAt: at(-7), findings: [finding("a"), finding("b", { remediationStatus: "resolved" }), finding("c"), finding("gone")] };
  const s = computeSecuritySummary({
    referenceTime: ref, baseline,
    findings: [finding("a", { remediationStatus: "resolved" }), finding("b"), finding("c"), finding("d")],
  });
  assert.deepEqual(s.changes.fixed, ["a"]);
  assert.deepEqual(s.changes.reopened, ["b"]);
  assert.deepEqual(s.changes.unchanged, ["c"]);
  assert.deepEqual(s.changes.added, ["d"]);
  assert.deepEqual(s.changes.notInCurrentScope, ["gone"]);
});

test("report model: same input, same output", () => {
  const input = { referenceTime: ref, findings: [finding("x", { severity: "high" }), finding("y", { remediationStatus: "resolved", dueDate: at(1), fixedDate: at(-1) })] };
  assert.deepEqual(computeSecuritySummary(input), computeSecuritySummary(structuredClone(input)));
});

// ---------------------------------------------------------------- route parsing
// The route decides which engagement opens. A path-style link must resolve to the same
// engagement as the equivalent hash, or a pasted URL silently opens the wrong one.
import { parseRoute } from "../dist/shared/route.mjs";

test("route: hash and path forms resolve to the same engagement", () => {
  const at = (pathname, hash) => parseRoute({ pathname, hash });
  assert.deepEqual(at("/engage", ""), { mode: "engage", engagementId: null });
  assert.deepEqual(at("/engage/eng_a", ""), { mode: "engage", engagementId: "eng_a" });
  assert.deepEqual(at("/engage", "#/engage/eng_a"), { mode: "engage", engagementId: "eng_a" });
  assert.deepEqual(at("/engage", "#/eng_a"), { mode: "engage", engagementId: "eng_a" });
  assert.deepEqual(at("/engage/eng_a", ""), at("/engage", "#/engage/eng_a"));
});

test("route: report links keep both identifiers, and other modes are recognised", () => {
  const at = (pathname, hash) => parseRoute({ pathname, hash });
  assert.deepEqual(at("/engage", "#/report/eng_a/rep_1"), { mode: "report", engagementId: "eng_a", reportId: "rep_1" });
  assert.deepEqual(at("/engage/eng_a/report/rep_1", ""), { mode: "report", engagementId: "eng_a", reportId: "rep_1" });
  assert.deepEqual(at("/engage", "#/chat"), { mode: "chat" });
  assert.deepEqual(at("/engage", "#/canvas"), { mode: "canvas" });
});

test("route: a report section fragment is not a route", () => {
  // The report's contents links used to write `#kr-sec-summary`, which parseRoute read as an
  // engagement id and navigated away from the report. The app now scrolls instead of writing
  // that fragment, so this pins the shape the router must not be given.
  const at = (pathname, hash) => parseRoute({ pathname, hash });
  assert.deepEqual(at("/engage", "#kr-sec-summary"), { mode: "engage", engagementId: "kr-sec-summary" },
    "a bare fragment is read as an engagement id, which is why the app must not write one");
});

// ---------------------------------------------------------------- chat threads
// A chat answer may quote evidence the acting role could read. Switching identity must not hand
// that answer to a role the server would refuse, so threads are keyed by identity as well.

import { chatKey, useChat } from "../dist/shared/chat-store.mjs";

test("chat: threads are isolated per identity and per node", () => {
  const store = useChat.getState();
  const operatorKey = chatKey("usr_operator", "nod_1");
  const readerKey = chatKey("usr_remediation", "nod_1");
  assert.notEqual(operatorKey, readerKey, "the same node under two identities is two threads");

  store.append(operatorKey, { question: "q", answer: "a", context: [], model: "m", at: "t" });
  assert.equal(useChat.getState().turns(operatorKey).length, 1);
  assert.deepEqual(useChat.getState().turns(readerKey), [],
    "another identity must not see the operator's answer");

  useChat.getState().clear(operatorKey);
  assert.deepEqual(useChat.getState().turns(operatorKey), []);
});

test("chat: a thread is bounded so the replayed conversation cannot grow without limit", () => {
  const key = chatKey("usr_operator", "nod_bounded");
  for (let i = 0; i < 20; i++) {
    useChat.getState().append(key, { question: `q${i}`, answer: `a${i}`, context: [], model: "m", at: `t${i}` });
  }
  const turns = useChat.getState().turns(key);
  assert.equal(turns.length, 12);
  assert.equal(turns[turns.length - 1].question, "q19", "the newest turn is kept");
});
