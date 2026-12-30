# VulnMapAI — Agent Guide

This file is for coding agents working in this repo. VulnMapAI is a **browser-only** tool: it scans
hosts with nmap, ranks Metasploit candidates, looks up advisories, and curates the results in the
Engage workspace. There is no command-line scan or report viewer, and no installable skills. It does
not test web apps, APIs, or source trees.

## Running it

```bash
# From a checkout (build the client once):
cd ui && npm ci && npm run build && cd ..
.venv/bin/python main.py        # serves http://127.0.0.1:1337 ; open the access link it prints
# Or, with Docker, the whole thing in one command:
./launch.sh                     # or docker compose up -d --build
```

`main.py` only starts the web server; the listen address and port come from the environment
(`VULNMAPAI_HOST`, loopback by default; `config.SERVER_PORT`). Scanning, exploitation, chat and
reports all happen in the browser. `LLM_URL`/`LLM_KEY` are optional and set in the UI (Settings) or
the environment; a scan still produces advisories and ranked modules with no model configured.

## How a scan runs

A scan is started from the workspace (**New scan**, or per-node discovery), goes through the one
engine in `orchestration/scan_service.py` (built on `orchestration/pentest.py`), and writes a run
directory under `report/` (`config.REPORT_DIR`, under `VULNMAPAI_DATA_DIR`). `run.json` records
`targets`, `start`, `finish`, `status`, `advisories`, `coverage`, `summary` and token `usage`. One
JSON file per service (`<host>_<port>.json`, `_udp` for UDP) carries the finding: identity, ranked
`candidates`, `advisory_ids`, `status` and `proof_of_concept` (null unless an authorized module
opened a session). The workspace imports a run through `engage/run_adapter.py`.

Nmap's `-sV` names the server technology (a Gitea instance on 3000 reads as a "Golang net/http
server"), so when a model is configured `PenetrationTester._fingerprint` refines the identity from
nmap's own probe and NSE evidence (`advising/fingerprint.py`, prompt `fingerprint_service_prompt`)
before ranking and the advisory lookup — a better product sharpens both. It runs only for a generic
or web-stack label with evidence to read (`_worth_refining`), caches per identity, is capped per run
(`FINGERPRINT_CALL_CAP`), and applies a change only at medium/high confidence. The reason is stored
as an `ai-fingerprint` script entry (surfaced by `run_adapter.py` as an `analysis:fingerprint`
observation), never applied silently. With no model (`enable_fingerprint` off) nmap's identity
stands. The heuristic `recon/nmap_identity.py::refine_service_identity` still runs first in the
scanner and importer and needs no model.

## Engage workspace

The Flask app also serves a graph-based assessment workspace at `/engage`, backed by the
`engage/` package. It reads finished run directories and never starts a scan by itself.

- A run becomes an engagement through `Engage → From scan run…`, or by posting `runId` to
  `POST /api/engagements/<id>/imports`. Permitted assets are recorded from the run's targets (or
  entered when the engagement is created) for reporting and labeling; they do not gate which
  targets may be added, imported, or acted on.
- `engage/run_adapter.py` maps a run onto the same normalized records the importers use, so a
  real scan is reconciled exactly like an imported artifact. Advisories become **potential**
  findings; never report one as confirmed without evidence or a reviewer decision.
- The graph draws the structural spine only: target → service → technology/endpoint
  (`CANVAS_KINDS` in `ui/web/engage/graph-model.ts`). Scan coverage, the advisory lookup, NSE
  output, Metasploit candidates, matched CVEs and the suggested next step are **attributes of a
  node**, shown in sections of its Overview tab after Linked entities, never as child nodes.
  `engage/graph.py::scan_details` routes each record to the node an operator would look at for it:
  coverage to the target, the lookup and detection to the service, and the service's NSE output,
  module candidates, matched advisories and suggested next step to the technology observed on it.
  A service with no identified product keeps those records itself, so nothing becomes unreachable.
  Findings keep their node (and so their review, remediation and report lifecycle) but are listed
  under the product and are not drawn on the canvas.
- The canvas is a dense spine: straight single-segment edges (`type: "straight"`), uniform layer
  gaps, and a node box of `NODE_W`×`NODE_H` in `ui/web/engage/graph-layout.ts` that must match
  `.eg-node` in `engage.css`. `normalizeLayers` rewrites the depth axis because ELK treats
  `spacing.nodeNodeBetweenLayers` as a minimum and adds its own padding. Edge labels are revealed
  on hover, not laid out between layers, which is what keeps the gaps tight.
- `LAYOUT_VERSION` (`engage/graph.py`, mirrored in `ui/shared/contracts.ts`) is stored on every
  saved view. Bump it when the automatic layout changes shape: a view saved under an older version
  is laid out afresh once, so a spacing or geometry change is not silently overridden by stale
  positions.
- `engage/auth.py` is access protection: off by default (embedded/test), `local` (the launcher's
  one-time `/auth?token=` link sets a signed session cookie), or `network` (a `VULNMAPAI_PASSWORD`
  login). It also enforces a `Host` allowlist (DNS-rebinding defence) and a same-origin check on every
  write. With it on, the acting identity comes from the session, not the editable `engage_user` cookie.
  `network` with no password falls back to `local`. Set it on in packaging, never in tests.
- `engage/scans.py` is the New-scan flow: `POST /api/scans` creates an engagement and scans several
 IP/CIDR targets into it through `orchestration/scan_service.py`; hostnames are refused and every bad
 line is reported with its number. When a scan starts, each single-host target is drawn on the canvas
 at once as an asset node (`_ensure_target_nodes`, keyed `asset|<canonical>` exactly as the import
 keys it, so the end-of-scan import reconciles rather than duplicates); the scan job carries those
 `nodeIds`, and the UI shows a node as "scanning" while a running scan (or discovery) points at it
 (`scanRunningFor`/`assetScanningFor` in `engage-store.ts`). A CIDR target is not pre-drawn, because
 its hosts are unknown until the scan finds them. Per-host `engage/discovery.py` still scans a single
 existing node. Single-user mode is the default (`VULNMAPAI_SINGLE_USER`, capability `singleUser`):
 the request identity is the administrator and the UI hides role switching.
- Two workspace operations touch the network, and both are closed vocabularies rather than
 command runners: `engage/discovery.py` (an nmap discovery run that now ranks Metasploit
 candidates and looks up advisories through the same `orchestration/scan_service.py` engine the
 batch scan uses, so a workspace scan and a hand-started one are enriched identically) and
 `engage/execution.py`
 (one Metasploit module the operator names). Both refuse a hostname for discovery or module
 runs because a name could resolve somewhere unintended. A module run records evidence always,
 and records a finding only when a session actually opens.
- The chat agent pauses before every **network** tool (`http_request`, `nmap_script`,
 `nmap_discover`, `msf_run_module`) and returns the proposed action for the operator to approve or
 reject (`POST .../chat/resume` with `sessionId` and `decision`). The server resumes with exactly
 that one action; an approval never carries to another call. Read tools still run freely.
- The inspector's **Chat** tab (`engage/chat.py`, after **Notes**) answers questions about the
 selected node with the configured `LLM_URL` model, and can act through a closed tool catalog
 (`engage/agent_tools.py`, `engage/agent_loop.py`). The model is given **native OpenAI function
 definitions** and the loop feeds each result back as a `tool` message; prose is never parsed for a
 command. Tools are read (`find_nodes`, `read_node`, `read_evidence`, `list_findings`,
 `read_history`, `engagement_summary`, `list_modules`, `lookup_advisories`) and network
 (`http_request` via curl, `nmap_script` over `ScannerConstants.FOLLOWUP_CHECKS`, `nmap_discover`,
 `msf_run_module`). `engage/agent_policy.py` maps each tool to a permission. There is still no
 shell route and no free-form command, flag or module-option string.
- `advising/llm.py::LLMClient.complete_message` returns the whole assistant message so `tool_calls`
  survive; `complete` is the text-only wrapper the scan path uses.
- There is no command or shell route, and none may be added. A request to run an arbitrary
 command or scan an arbitrary target is a product decision to raise, not a route to bolt on.
- The client source is `ui/`. Rebuild it with `cd ui && npm run build` after any change there.
  `ui/dist/` is gitignored, so a fresh checkout needs that build before `/engage` will load. The
  Docker image builds it in a Node stage, so a container needs no local build.
- Packaging: `build/final_image/Dockerfile` is one self-contained build (no pre-published base
  image, nothing compiled from source): a Node stage builds the client, and the `app` stage starts
  from `kalilinux/kali-rolling`, apt-installs nmap/metasploit-framework/python3/openvpn and
  pip-installs the requirements into a venv at `/opt/venv`. It `COPY . .` so adding or renaming a
  package never breaks the build. A `test` stage (`--target test`) runs the offline suite; `app` is
  the default stage. `compose.yml` builds that stage (`target: app`, image `vulnmapai:latest`) and
  publishes `127.0.0.1:1337` with a health check and the `vulnmapai-data` volume; `launch.sh`/
  `launch.ps1` build the image on first run, then start it and open the access link. All mutable
  state lives under `VULNMAPAI_DATA_DIR` (`config.DATA_DIR`, default the checkout). `GET /api/health`
  is exempt from the auth gate so a container health check works. The server runs threaded in one
  process.
- `report/engage-db.json` is the workspace database and is not tracked.
- Credentials come from the environment first: `config.py` loads the checkout's `.env` at startup
  (explicit `PROJECT_ROOT/.env`, so the working directory does not matter), and `compose.yml` reads
  the same `.env` (`env_file`, optional) and passes it into the container — the file is never baked
  into the image. `engage/settings.py` freezes the keys the environment provided at import, so those
  show as environment-supplied (read-only, no warning) and are never shadowed by the settings file.
- `report/settings.json` holds endpoints and keys set from the UI (`engage/settings.py`), written
  owner-only and not tracked. A value already in the real environment wins and is read-only in the
  UI; a saved secret is never returned by the API. `GET /api/health` reports what works and what a
  missing dependency disables; required checks (nmap, a writable data directory) gate scanning.
  A database that cannot be read is renamed to `engage-db.json.corrupt-<time>` and reported in the
  UI (`storageNotice`), never overwritten.
- `engage/jobs.py` marks discovery and module jobs left `running` by an earlier process as
  `interrupted`, on the first request rather than at import, because a command-line scan imports the
  app too. It never restarts a job: a retry is the operator's action.

## Safety

- Scan only a target the user named in this conversation.
- Scanning and ranking never launch a module. A module runs only when an operator names it and
  confirms it in the UI, and the chat agent pauses for approval before any live action. There is no
  flag or route that runs modules in bulk.
- There is no shell or free-form command route, and none may be added. A request to run an arbitrary
  command or scan an arbitrary target is a product decision to raise, not a route to bolt on.
- Do not write API keys into the repo. `.env` and `report/settings.json` are gitignored.
