// Pure-function tests: identifiers and scope, graph read model, deterministic report metrics.
import assert from "node:assert/strict";
import { test } from "node:test";
import { isRelationshipAllowed, RELATIONSHIP_SCHEMA, ROLE_PERMISSIONS } from "../dist/shared/contracts.mjs";
import { matchScope, parseIdentifier, parseScopeEntry, splitIdentifiers } from "../dist/shared/identifiers.mjs";
import { computeSecuritySummary, summarySentences } from "../dist/shared/security-report-model.mjs";
import { attributeOwners, canvasNodes, computeHierarchy, computeVisibility, DEFAULT_FILTERS, descendants, searchNodes } from "../dist/shared/graph-model.mjs";
import { compareRowLine } from "../dist/shared/compare-format.mjs";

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

// ---------------------------------------------------------------- compare rows
// The comparison API names version fields earlier_product/earlier_version/later_*; the row renderer
// must read those, not a nonexistent from/to, or a "Versions changed" row shows only host:port.

test("compare row: a versions_changed row shows the product and version that changed", () => {
  const row = compareRowLine({
    host: "10.0.0.5", port: 80, protocol: "tcp",
    earlier_product: "Apache", earlier_version: "2.4.49",
    later_product: "Apache", later_version: "2.4.50",
  });
  assert.equal(row, "10.0.0.5:80/tcp · Apache 2.4.49 → Apache 2.4.50");
});

test("compare row: a missing version part is dropped, not shown as blank", () => {
  // Gitea exposes no version: the product still renders, with no trailing space or stray separator.
  assert.equal(
    compareRowLine({ host: "10.0.0.5", port: 3000, protocol: "tcp", earlier_product: "Golang net/http", later_product: "Gitea" }),
    "10.0.0.5:3000/tcp · Golang net/http → Gitea");
  // A port row (no version fields) is unaffected.
  assert.equal(compareRowLine({ host: "10.0.0.5", port: 22, protocol: "tcp", service: "ssh" }), "10.0.0.5:22/tcp · ssh");
});

// ---------------------------------------------------------------- graph model

const node = (id, kind, label, entity = {}) => ({ id, engagementId: "e", entityKind: kind, entityId: `ent_${id}`, label, revision: 1, noteCount: 0, entity: { kind, id: `ent_${id}`, ...entity } });
const edge = (id, s, t, rel) => ({ id, engagementId: "e", sourceNodeId: s, targetNodeId: t, relationship: rel, provenanceIds: [] });
const nodes = [
  node("a", "asset", "192.0.2.10", { identifier: "192.0.2.10" }),
  node("b", "asset", "192.0.2.20", { identifier: "192.0.2.20" }),
  node("s", "service", "80/TCP", { assetId: "ent_a", port: 80, transport: "tcp", product: "nginx" }),
  node("t", "technology", "nginx 1.24.0", { assetId: "ent_a", name: "nginx", version: "1.24.0" }),
  node("f", "finding", "Outdated component", { assetId: "ent_a", subjectId: "ent_s", severity: "high", validation: "potential", remediationStatus: "open", cve: ["CVE-2099-10001"], cwe: [] }),
  node("e", "evidence", "Banner", { title: "Banner", contentHash: "abc" }),
  node("o", "observation", "Cert", { assetId: "ent_a", subjectId: "ent_s", title: "Cert", obsKind: "certificate", tool: "t" }),
];
const edges = [edge("1", "a", "s", "exposes"), edge("2", "s", "t", "associated-with"), edge("3", "s", "f", "associated-with"), edge("4", "e", "f", "supports"), edge("5", "o", "s", "observed-on")];

test("hierarchy: the canvas draws the structural spine and nothing else", () => {
  const h = computeHierarchy(nodes, edges);
  assert.deepEqual(h.roots, ["a", "b"], "multiple roots are kept");
  assert.deepEqual(descendants(h, "a").sort(), ["s", "t"], "a target exposes services, a service its product");
  assert.equal(h.parent.has("f"), false, "a finding is an attribute of a node, not a branch");
  assert.equal(h.parent.has("o"), false, "an observation is an attribute of a node, not a branch");
  assert.equal(h.parent.has("e"), false, "evidence is an attribute of a node, not a branch");
  assert.notEqual(h.component.get("a"), h.component.get("b"));
  assert.equal(h.componentCount, 2);
});

test("hierarchy: an attribute record is owned by the node its Overview shows it in", () => {
  const owners = attributeOwners(nodes, edges);
  assert.equal(owners.get("s"), null, "a drawn node is its own owner");
  assert.equal(owners.get("f"), "t", "a finding on a service belongs to that service's product");
  assert.equal(owners.get("o"), "s", "an observation on a service stays with the service");
  assert.equal(owners.get("e"), "t", "evidence follows the finding it supports, and so reaches the product");
});

test("visibility: collapsing and filtering hide nodes without removing data", () => {
  const h = computeHierarchy(nodes, edges);
  const collapsed = computeVisibility(nodes, h, ["s"], DEFAULT_FILTERS);
  assert.equal(collapsed.hiddenChildren.get("s"), 1, "only the product is below the service on the canvas");
  assert.deepEqual([...collapsed.visible].sort(), ["a", "b", "s"]);
  // Attribute records are never drawn, so a filter on their state hides nothing from the canvas.
  const filtered = computeVisibility(nodes, h, [], { ...DEFAULT_FILTERS, severities: ["low"] });
  assert.equal(filtered.visible.size, 4, "the spine is unaffected by a finding severity filter");
  assert.equal(nodes.length, 7, "the node list itself is untouched");
});

test("visibility: an entity kind filter narrows the canvas", () => {
  const h = computeHierarchy(nodes, edges);
  const onlyServices = computeVisibility(nodes, h, [], { ...DEFAULT_FILTERS, kinds: ["service"] });
  assert.deepEqual([...onlyServices.visible].sort(), ["s"]);
  assert.ok(onlyServices.hiddenByFilter.has("t"));
});

test("search: label, identifier, owning asset, finding title and references", () => {
  assert.deepEqual(searchNodes(nodes, "cve-2099").map((n) => n.id), ["f"]);
  assert.deepEqual(searchNodes(nodes, "nginx").map((n) => n.id).sort(), ["s", "t"]);
  assert.deepEqual(searchNodes(nodes, "192.0.2.10 finding").map((n) => n.id), ["f"], "terms are combined; asset identifier matches owned entities");
  assert.deepEqual(searchNodes(nodes, "   "), []);
});

test("canvas: only the structural spine is drawn", () => {
  assert.deepEqual(canvasNodes(nodes).map((n) => n.id).sort(), ["a", "b", "s", "t"]);
  const h = computeHierarchy(nodes, edges);
  assert.deepEqual(h.visualEdges.map((e) => e.id).sort(), ["1", "2"], "an edge to an attribute record is not drawn");
});

// ---------------------------------------------------------------- layout density
// The tree is meant to read as a dense spine, so the layer gap is exact and the node box the
// layout reserves matches what the CSS draws. A drift between the two would silently reintroduce
// the sparse, wide-gutter look these constants exist to prevent.

import { computeLayout, NODE_H, NODE_W } from "../dist/shared/graph-layout.mjs";

test("layout: every layer is the same distance apart, with no extra gutter", async () => {
  // A wide fan-out, like a target with many open ports: this is the shape where ELK adds its own
  // padding between the first two layers, so a small graph would not expose it.
  const wide = [node("a", "asset", "192.0.2.10", { identifier: "192.0.2.10" })];
  const wideEdges = [];
  for (let i = 0; i < 10; i++) {
    wide.push(node(`s${i}`, "service", `${1000 + i}/TCP`, { assetId: "ent_a", port: 1000 + i, transport: "tcp" }));
    wide.push(node(`t${i}`, "technology", `Product ${i}`, { assetId: "ent_a", name: `Product ${i}` }));
    wideEdges.push(edge(`e${i}`, "a", `s${i}`, "exposes"), edge(`f${i}`, `s${i}`, `t${i}`, "associated-with"));
  }
  const h = computeHierarchy(wide, wideEdges);
  const target = await computeLayout({
    hierarchy: h, layoutIds: new Set(wide.map((n) => n.id)), positions: {}, pinned: new Set(),
    direction: "RIGHT", affected: "all",
  });
  const gaps = [0, 1, 2, 3, 4].map((i) => target[`s${i}`].x - target.a.x - NODE_W);
  assert.equal(new Set(gaps).size, 1, `every service sits in one layer, got ${gaps}`);
  const firstGap = gaps[0];
  const secondGap = target.t0.x - target.s0.x - NODE_W;
  assert.equal(firstGap, secondGap, `layers must be equidistant; first ${firstGap}px, second ${secondGap}px`);
  assert.ok(firstGap > 0 && firstGap <= 60, `layers should be close together, got ${firstGap}px`);
});

test("layout: sibling branches are tightly stacked", async () => {
  const twoBranches = [
    ...nodes,
    node("s2", "service", "443/TCP", { assetId: "ent_a", port: 443, transport: "tcp" }),
  ];
  const branchEdges = [...edges, edge("9", "a", "s2", "exposes")];
  const h = computeHierarchy(twoBranches, branchEdges);
  const target = await computeLayout({
    hierarchy: h, layoutIds: new Set(["a", "s", "t", "s2"]), positions: {}, pinned: new Set(),
    direction: "RIGHT", affected: "all",
  });
  const [first, second] = ["s", "s2"].map((id) => target[id].y).sort((x, y) => x - y);
  assert.ok(second - first - NODE_H <= 32, `siblings should be stacked tightly, gap was ${second - first - NODE_H}px`);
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
