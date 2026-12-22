# VulnMapAI — Engage workspace (client)

The browser client for the Engage workspace: a graph-based, evidence-centred assessment view with
a node inspector, result imports, a findings lifecycle and template-based reports.

**This is now the client half of the workspace.** The API it talks to is served by the Python
application in this repository (`engage/`), not by the Node mock service this folder originally
shipped with. The mock service and its database are gone; the client's HTTP surface is unchanged.

## Build

```bash
npm install --ignore-scripts
npm run build        # writes dist/assets/{app.js,app.css} and dist/shared/*.mjs
```

| Command | What it does |
|---|---|
| `npm run build` | Build the shared modules and the browser bundle |
| `npm run watch` | Rebuild the browser bundle on change |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` | `node --test` over the client's pure modules |

`dist/` is not tracked. The Python server serves the built bundle from `/assets` and the page from
`/engage`, so `npm run build` is required after any change here.

## Where things are

| Path | What it holds |
|---|---|
| `web/` | The client: shell, graph canvas, inspector, dialogs, report view |
| `shared/contracts.ts` | Closed vocabularies, the relationship schema and role permissions |
| `shared/identifiers.ts` | Identifier and scope rules, mirrored by `engage/identifiers.py` |
| `shared/security-report-model.ts` | The report calculation, mirrored by `engage/report_model.py` |
| `web/engage/graph-model.ts` | Hierarchy, visibility and search over the graph read model |
| `test/` | `node --test` cases for the pure modules above |

The two `shared/` modules that also exist on the server have a Python twin, and both sides are
pinned by tests in the main suite. When changing one, change the other.

## Run it

Start the Python application from the repository root, then open the workspace:

```bash
.venv/bin/python main.py --scope <ip-or-cidr> --top_ports 500
# or, to open a saved run without scanning:
.venv/bin/python main.py --serve
```

`http://localhost:1337/engage` is the workspace; `http://localhost:1337/` is the original scan
viewer.

## What the client does not do

It never starts a scan, and the API it calls has no command or execution route. Discovery is
listed as unavailable and the workspace reads the results a run already wrote. That boundary is
deliberate: scanning is a command-line decision with its own scope and authorization flags.

## Identity

The workspace acts as one of five seeded roles (operator, reviewer, remediation owner, reader,
administrator), switchable from the top bar. Roles are enforced by the server, not the client.
