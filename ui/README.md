# VulnMapAI — Engage workspace (UI + mocked Engagement API)

A standalone implementation of the Engage workspace described in
`VulnMapAI_Engage_Implementation_Specification.md`: a graph-based, evidence-centred
assessment workspace with a node inspector, result imports, a findings lifecycle and
template-based reports. The backend is a mock (`server/`) that implements the logical API of
spec §9.3 in plain `node:http`, with synthetic data for reserved documentation addresses only.

## Run

```bash
npm install --ignore-scripts
npm start            # builds, then serves http://127.0.0.1:4317
```

| Command | What it does |
|---|---|
| `npm start` | Build the bundles and start the mock service (UI + API on one port) |
| `npm run watch` + `npm run serve` | Rebuild on change / serve without rebuilding |
| `npm test` | 39 `node --test` cases (contracts, importers, consistency, access, reports) |
| `npm run typecheck` | `tsc --noEmit` |
| `npm run reset` | Delete `data/mock-db.json` so the next start re-seeds the demo |

Options: `--port <n>`, `--no-persist` (memory only), `MOCK_LATENCY_MS` (default 120).
Works on Node 18.19+ (the spec's Node 24 is not required).

### Five-minute walkthrough

1. The seeded engagement opens in Engage with one populated target and two empty ones.
2. Right-click `192.0.2.20` → **Import results** → pick the Nmap sample → review the change
   set (warnings, skipped out-of-scope host) → **Commit**. The graph grows without a reload.
3. Import **Baseline observations** again: every record is *unchanged*, no revision is created.
4. Import **Conflicting observation**: choose per field which value the summary carries.
5. Select a finding → **Actions** → *Update validation status*. As operator, confirming a
   finding without supporting evidence is refused; as reviewer it is an explicit decision.
6. **Generate Report** (bottom right) → template and scope → draft preview → request review.
   Switch the mock user (top right) to the reviewer → publish → *Print view / PDF*.
7. Switch to the reader: only published reports are available.

## What is implemented

| Spec | Where |
|---|---|
| FR-001 Engage default; mode navigation | `web/workspace/Shell.tsx` |
| FR-002/003 engagement + targets, scope validation | `shared/identifiers.ts`, `server/lib/graph.mjs`, `web/engage/Dialogs.tsx` |
| FR-004/005 selection, context menu, six inspector tabs | `GraphCanvas.tsx`, `ContextMenu.tsx`, `NodeInspector.tsx`, `action-registry.ts` |
| FR-006/007/015 ingestion, idempotency, progress/cancel/failure | `server/lib/ingest.mjs`, `server/lib/importers/`, `ImportDialog` |
| FR-008/009 search and filters with visible counts | `graph-model.ts`, `GraphToolbar.tsx` |
| FR-010/011/016 pan/zoom/drag/pin/fit/layout, collapse, undo/redo | `graph-layout.ts`, `graph-view-store.ts` |
| FR-012 persistence of data and per-user layout | `server/lib/core.mjs` (JSON file), `/view` resource |
| FR-013/014 notes, validation decisions, evidence, redaction | `server/lib/findings.mjs`, `server/lib/evidence.mjs`, `ActionDialogs.tsx` |
| FR-017–019 persistent report action, snapshot drafts, publish/reopen | `ActivityPanel.tsx`, `ReportDialog.tsx`, `server/lib/reports.mjs` |
| FR-020 access control, non-disclosing errors | `server/lib/core.mjs` (`getDoc`, `requirePermission`) |
| FR-021 exports (graph SVG, records JSON, findings CSV) | `ExportDialog`, `server/lib/reports.mjs` |
| FR-022 light/dark, keyboard, table alternative | `web/kit/`, `EntityTable.tsx` |
| §12.4 single calculation module | `shared/security-report-model.ts` (used by service and UI) |
| §10 events | SSE at `/api/events`, revision-guarded client in `engage-store.ts` |

Boundaries from §1.2 and §14 are structural, not just documented: the action catalog is a
closed registry of view, review and record actions; the API has no command or execution
route; request bodies with unknown fields are rejected; evidence is only ever delivered as
JSON text and rendered as plain text; the page ships a CSP without `unsafe-eval` or inline
script.

## Mock API

All under `/api`; errors are `{ "error": { code, message, details } }`.

```
GET/POST  /session                      mock identity (cookie)
GET       /capabilities /importers /fixtures /report-templates
GET/POST  /engagements                  GET /engagements/:id
GET       /engagements/:id/graph        read model at the committed revision
POST      /engagements/:id/assets
GET       /engagements/:id/nodes/:nid   detail, notes, history, evidence, observations
POST      /engagements/:id/nodes/:nid/notes        PATCH .../notes/:noteId
GET       /engagements/:id/nodes/:nid/advisories   synthetic, read-only references
POST      /engagements/:id/edges
POST      /engagements/:id/findings     PATCH .../findings/:fid
POST      /engagements/:id/findings/:fid/review | /remediations
PATCH     /engagements/:id/remediations/:rid | /observations/:oid
GET/POST  /engagements/:id/evidence     PATCH .../:eid, POST .../:eid/links | /verify, GET .../:eid/content
GET/POST  /engagements/:id/imports      GET .../:iid, POST .../:iid/commit | /cancel
GET/PUT   /engagements/:id/view         per-user layout state
GET/POST  /engagements/:id/reports      GET/PATCH .../:rid, POST .../:rid/request-review | /publish | /new-version | /cancel
GET       /engagements/:id/reports/:rid/export?format=json|csv
GET       /engagements/:id/export?format=json|findings-csv
GET       /engagements/:id/history
GET       /events?engagement=:id        SSE, 15 s heartbeat
```

Semantic edits take `expectedRevision` and answer `409 conflict` when stale. Imports and
report creation are idempotent (artifact hash / `idempotencyKey`). Domain changes commit
atomically on a private copy; a failed or cancelled operation leaves the last revision intact.

Mock identities: operator, reviewer, remediation owner, reader, administrator. A second,
ungranted engagement exists to exercise cross-engagement denial.

## Decisions and deviations

The folder contained only the specification, so the "reuse the existing repository" parts
could not be verified or reused. What that meant in practice:

- **Standalone shell.** Chat, Split and Canvas are navigation placeholders. Engage is always
  the default entry (§18.3 item 7 is a product decision still open).
- **Design tokens and fonts.** `@sds/tokens` and Spaceship Sans come from an internal
  registry. `web/kit/sds-tokens.css` is a replaceable `--sds-*` layer with the same roles;
  `kit.css` is the only file that maps it to `--kit-*`. Spaceship Sans is first in the font
  stack but its WOFF2 files are not shipped; the system sans is used until they are added.
- **Stack.** React 19.2.0, TypeScript 7.0.2, esbuild 0.25.10, Zustand 4.5.7, react-markdown
  10.1.0 and remark-gfm 4.0.1 are pinned as documented. New graph dependencies:
  `@xyflow/react` 12.12.1 and `elkjs` 0.12.2 (loaded lazily, outside the startup bundle).
  React Flow's attribution is left visible.
- **Contracts.** `shared/contracts.ts` is hand-written. In the real repository these should
  be generated from the Pydantic contracts (§9.1); Zod and the generator are not used here.
- **Layout direction.** Default is left-to-right: with 212 px nodes it fits the demo graph at
  about 65 % zoom, against about 38 % top-to-bottom. Top-to-bottom is one click away in Layout.
- **Discovery.** No approved discovery capability is registered, so the action is listed but
  disabled with that reason; imports and manual records cover the workflow (§6.2).
- **PDF.** Produced by the browser from the print view (A4, repeated header, page numbers,
  light theme). Server-side Chromium rendering is not part of the mock.
- **Narrative.** Human-written Markdown plus an "insert computed summary" helper. No model
  is called anywhere.
- **Not built:** ECharts dashboards, baseline dashboards, decks and Open Design (Phase 5),
  SARIF/CSAF/VEX exports, real artifact storage, Postgres, Helm/Docker.

## Verification done

- `npm test`: 39 passing. `npm run typecheck`: clean.
- Driven in headless Chrome: add/import/commit, repeat and conflicting imports, failed
  import, search, filter, collapse, drag + pin + undo, reload persistence, table view,
  multi-select, evidence preview with hostile markup (stays inert), hash verification,
  advisory → potential finding, refused confirmation, report draft → review → publish → PDF,
  dark theme, reader role, 820 px and 390 px widths, keyboard context menu.
- Not verified: screen-reader behaviour with a real assistive technology, contrast ratios of
  the replacement tokens against a formal checker, graphs beyond a few dozen nodes, Firefox
  and Safari. Browser checks were scripted ad hoc and are not part of `npm test`.

All data is synthetic (RFC 5737 addresses, `.test` names, `CVE-2099-*` identifiers).
