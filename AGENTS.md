# VulnMapAI — Agent Guide

This file is for coding agents that run VulnMapAI or work in this repo. VulnMapAI scans hosts with nmap, ranks Metasploit candidates, and writes a JSON report. It does not test web apps, APIs, or source trees.

Installable workflows, for this checkout or another project:

```bash
npx skills add davidalami/VulnMapAI
```

- `scan-with-vulnmapai` — unattended scan. This is the default. Full steps in `skills/scan-with-vulnmapai/SKILL.md`.
- `interactive-assessment-with-vulnmapai` — conversational loop with a confirmation prompt. Use it only when the user asks for that loop. Full steps in `skills/interactive-assessment-with-vulnmapai/SKILL.md`.

Run both commands from a VulnMapAI checkout. `LLM_URL` and `LLM_KEY` must already be in `.env`. During a batch scan a missing value blocks on `input()` while the first report is prepared. During an interactive session the planner prints that it could not be reached and takes no action.

## Batch scan

```bash
.venv/bin/python main.py --scope <ip-or-cidr> --top_ports 500
```

`--scope` is required. Repeat it for more than one network. It accepts IPs and CIDRs and rejects hostnames. Do not pass positional targets. The scan finds open ports first, then runs version detection and scripts only on those ports. `--udp` and `--ipv6` are off unless passed. An IPv6 `--scope` needs `--ipv6`.

Use `python` only when `.venv/bin/python` is absent. If `nmap` is missing, use the image instead of installing it. The image entrypoint is `python /app/main.py`, so arguments append. Do not replace the entrypoint with bash.

```bash
docker run --rm --env-file .env -v "$PWD":/app -e VULNMAPAI_HOST=0.0.0.0 -p 127.0.0.1:1337:1337 quantumcrack/vulnmapai-final:latest --scope <ip-or-cidr> --top_ports 500
```

The process stays up after a finished scan and serves http://localhost:1337/. It listens on 127.0.0.1 because it has no login; `VULNMAPAI_HOST` changes that, and a container needs `0.0.0.0` for its published port to work. Pass `--no-serve` to write the run and exit instead. Exit 0 means the scan finished. A non-zero exit means it failed.

To reopen a saved run without scanning, pass `--serve`. `--serve` does not take `--scope` and does not start a scan. With no name it opens the latest run. `--serve <run-directory>` opens that run. The page lists earlier runs with start, targets, and status, and `/compare` compares two runs: ports that opened or closed, versions that changed, advisories that appeared or disappeared, and modules that became version-confirmed or stopped matching.

```bash
.venv/bin/python main.py --serve
.venv/bin/python main.py --serve <run-directory>
```

Each scan is a new directory under `report/`. Older directories are kept. `run.json` records `targets`, `start`, `finish`, and `status` (`running`, `completed`, or `failed`), plus `advisories`: every advisory retrieved in the run, once per host, with the ports that matched. It also records `coverage`, one row per host the scan checked, and `summary`, written from those rows and the stored advisories. A coverage row names the host, the ports requested, the ports that were open, and for each open service whether the advisory lookup ran, was skipped, or failed and why, and whether ranking used Baseten or the local heuristic. A host with no open ports still gets a row. The same directory holds the nmap XML from both passes, named `nmap-pass1-*.xml` and `nmap-pass2-*.xml`, and any allowlisted follow-up check as `nmap-check-*.xml`. Read a run only after `status` is `completed` or `failed`. The directory this command wrote is the one with the latest `start`.

One JSON file is written per discovered service, named `<host>_<port>.json` for TCP and `<host>_<port>_udp.json` for UDP, and only after its payload is complete. A host outside `--scope` is not written.

The payload keys are `title`, `finding`, `discoveries`, `advise`, and `full_discovery_result`. The `finding` is the record: an `identity` (host, port, protocol, product, version, script output, and the CPE nmap reported), `candidates` (`path`, `version_confirmed`, `relevance`, best first), `advisory_ids` naming records in `run.json`, `advisory_reason` when the lookup produced nothing, `advisory_match` when a version-less CPE match may be broader than the service, a `status` of `ranked`, `version-confirmed`, or `executed`, and `proof_of_concept`, which is null unless an authorized module returned a session. The ranked candidates are kept whether or not execution was authorized. A high rank does not authorize execution. With no CVE id, lookup uses the CPE first and falls back to a keyword search.

## Interactive assessment
```bash
.venv/bin/python main.py --interactive --scope <cidr-or-ip>
```

`--scope` is required and is the only target list. It accepts IPs and CIDRs. Hostnames are rejected. `--udp` and `--ipv6` work here too, and an IPv6 scope needs `--ipv6`. A scan uses the same two passes as a batch scan. The session prompts `y/N` before each network action and treats anything other than `y` or `yes` as no. Do not pass `--auto-approve` unless the user asked to skip that prompt. This mode does not write a run directory and does not start the viewer.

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
 line is reported with its number. Per-host `engage/discovery.py` still scans a single existing node.
 Single-user mode is the default (`VULNMAPAI_SINGLE_USER`, capability `singleUser`): the request
 identity is the administrator and the UI hides role switching.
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
- Packaging: `compose.yml` publishes `127.0.0.1:1337` with a health check and the `vulnmapai-data`
  volume; `launch.sh`/`launch.ps1` start it and open the access link. All mutable state lives under
  `VULNMAPAI_DATA_DIR` (`config.DATA_DIR`, default the checkout). `GET /api/health` is exempt from the
  auth gate so a container health check works. The server runs threaded in one process.
- `report/engage-db.json` is the workspace database and is not tracked.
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
- Omit `--authorize-module` and `--authorize-all-modules` unless the user asked to run Metasploit modules. Without either flag the run scans and ranks and launches nothing. `--authorize-all-modules` runs every ranked candidate that is version-confirmed or an auxiliary; it cannot be combined with `--authorize-module`.
- Do not invent a shell command for VulnMapAI to run. In the interactive loop the tool's model must reply with one of `scan`, `suggest_exploits`, `run_exploit`, `summarize`, or `finish`.
- Do not write API keys into the repo. `.env` is gitignored.
