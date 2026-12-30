# VulnMapAI
VulnMapAI combines the power of nmap’s detailed network scanning with the natural language processing capabilities of a self-hosted (or any OpenAI-compatible) large language model to generate comprehensive and intelligible vulnerability reports. It aims to facilitate the identification and understanding of security vulnerabilities.

## Features
- **Automated Network Scanning:** Uses Nmap for automated discovery and scanning of systems.
- **Exploit Suggestions:** Offers suggestions for potential exploits based on discovered services and versions.
- **Report Generation:** Creates comprehensive reports based on discovery and suggested exploits.
- **Metasploit Integration:** Integrates with Metasploit for searching and verifying exploits.
- **Multi-Process Scanning:** Leverages multi-process capabilities for efficient network scanning.

>  **Upgrading from the command-line version?** This release is browser-only — the CLI and the old
>  report viewer are gone, and your existing scan runs are reused. See
>  [MIGRATION.md](MIGRATION.md) for where each flag went. The last CLI version is tagged `cli-final-v1`.

## Quickstart (Docker)

One command gets a browser-only scanner, with the UI built in and access protection on:

```bash
./launch.sh          # macOS/Linux — starts VulnMapAI and opens the browser at its access link
```

On Windows, run `launch.ps1` in PowerShell. The first run builds the image from this checkout (a
few minutes — there is nothing to pull); later runs start instantly. Both scripts then wait for
health and open the one-time access link the server prints. State (scan runs, the workspace,
settings) lives on the `vulnmapai-data` volume; the port is published on `127.0.0.1` only. To scan a
practice target, start the optional demo with `docker compose --profile demo up -d` and scan its
container address.

Prefer plain Compose? `docker compose up -d --build` does the same build-then-start.

## Getting Started (from source)

### Prerequisites
- Python 3.x
- Metasploit Framework
- Nmap
- Required Python libraries: `httpx`, `pymetasploit3`

OR

- Docker

### LLM configuration
VulnMapAI talks to an **OpenAI-compatible Chat Completions endpoint**, so you can point it at any self-hosted model server (vLLM, Ollama, LocalAI, LM Studio, …) or at OpenAI itself.

Copy `.env.example` to `.env` and fill in your endpoint:
```
LLM_URL=http://localhost:8000/v1/chat/completions
LLM_KEY=your-api-key
LLM_MODEL=deepseek-ai/DeepSeek-V4-Flash-0731   # optional, this is the default
```
The `.env` is loaded automatically at startup, from the checkout no matter which directory you
launch from. Running with Docker, `compose.yml` reads the same `.env` and passes it into the
container (the file is never baked into the image). When the endpoint and key are present the
Settings dialog shows them as supplied by the environment and the health check stops warning about
AI; otherwise set them from the browser in **Settings** (the wrench in the top bar).

### Advisory evidence
Before the model writes a report, VulnMapAI looks up the service against public advisory sources. The model is told to name a vulnerability only when that lookup returned it, and to put the record's URL next to the id. No API key is required.

The records are stored once per host in `run.json`, under `advisories`, with the ports where each matched. Each service file cites them by id, so the same advisory seen on two ports is stored once rather than copied into both files. A service whose lookup produced nothing records `advisory_reason` instead, so a skipped lookup is distinguishable from one that ran and found nothing.

- **A CVE id already in the scan** (nmap script output) is fetched from OSV, NVD, and GitHub's public advisory API. NVD's CVSS score, vector, and CWE are kept when NVD sent them.
- **A CPE nmap reported, with no CVE id,** is converted to CPE 2.3 and sent to NVD. A CPE with a version uses `cpeName`. A CPE with no version uses `virtualMatchString`, and the finding says that match may be broader than the scanned service.
- **A product and version, with no CVE id and no usable CPE,** is sent as one NVD keyword search. Generic service names such as `http` or `ssh` are not searched unless a CPE is present. If the CPE query returns nothing, the keyword search still runs when the banner is searchable.
- **Vendor advisories** are the reference links those records already carry. The vendor page itself is not downloaded.

NVD allows 5 requests per 30 seconds without a key. Lookups run until that window is full, then wait for it to roll forward. `NVD_API_KEY` raises the quota to 50 per 30 seconds; `GITHUB_TOKEN` raises GitHub's hourly budget. A timeout, a missing token, or a rate limit skips that source and the report is still written. This product uses data from the NVD API but is not endorsed or certified by the NVD.

### Candidate ranking
Exploit suggestions are ordered by Baseten mammoth, a decision model. This is not a Chat Completions call. VulnMapAI POSTs the discovered service and each shortlisted module to `https://inference.baseten.co/v1/systemone` and reads a yes-probability for each module. A module is kept when that probability is at least 0.5, then sorted highest first.

The shortlist is still the local module index: a module is sent only when its name or description mentions the discovered service. Product labels and module text rarely agree word for word — nmap reports `OpenSSH` while a module says `SSH`, and `Samba smbd` matches nothing as one string — so the label's parts are matched too, against module names and paths only. A part the index itself uses as a path segment (`ssh`, `ftp`, `smb`) is kept; a part that names a category (`http`, which most modules are filed under) is not. The index is larger than one request (128 questions), and the model is not allowed to name a module path of its own. `version_confirmed` stays a text match against the module. A high probability does not authorize execution. Running a module from the workspace, and that version match, are still required before anything runs.

Set `BASETEN_API_KEY` in `.env`. `BASETEN_MODEL` defaults to `decision-models/baseten-mammoth-27b-latest`. Each question fits in the model's 16,000-token context. Input is billed at $0.10 per million tokens; the answer is not billed. If the key is missing, or the request fails, ranking falls back to the local name/description score and the scan continues.

### Using VulnMapAI

Everything happens in the browser; there is no command line. Start the app (see
[Quickstart](#quickstart-docker) or [Running it](#running-it)), open the workspace, and:

1. **New scan** — paste the IPs or CIDRs you are authorized to scan, pick a depth, confirm, start.
2. Watch services, advisories and ranked Metasploit candidates appear as the scan runs.
3. Inspect a finding, discuss it in **Chat**, and — when you choose to — run an approved module.
4. Generate a report, or **Compare runs** to see what changed between two scans.

Active exploitation is always opt-in and per-action: a module runs only when you name it and
confirm it, and the chat pauses for your approval before any live action. See
[What you can do from the GUI](#what-you-can-do-from-the-gui) below.

## Engage workspace (GUI)

The same server also hosts **Engage**, a graph-based assessment workspace, at
`http://localhost:1337/engage`. It turns a finished scan run into an engagement you can read,
annotate and report on.

### Access protection

A workspace that can launch exploits should not be driven by anyone who can reach the port.
Protection is controlled by `VULNMAPAI_AUTH`:

- **off** — no gate (the default when the app is embedded, and in the test suite).
- **local** — the launcher opens a one-time link (`/auth?token=…`) that sets a signed session
  cookie; every other request is refused. No password, because the token never leaves the machine.
- **network** — a password is required (`VULNMAPAI_PASSWORD`); you sign in once. Use this only when
  the server is deliberately exposed beyond loopback. `network` with no password falls back to local.

In every mode the server checks the `Host` header against an allowlist (so a DNS-rebinding page
cannot reach a loopback server) and requires a same-origin `Origin` on state-changing requests. The
shipped container and launcher turn `local` on for you.

### Settings and health, in the browser

Open **Settings** (the wrench in the top bar) to set the AI endpoint and keys, and to see a system
health panel: nmap, Metasploit, the AI endpoint, the module index age and the data directory. A
scan runs with no AI key — only the written summaries and chat need one. Keys are stored only on
this machine (`report/settings.json`, owner-only) and are never shown back in the page; a value
already set in the environment wins and is shown as read-only. `GET /api/health` is the same data
for scripts.

### Running it

The GUI is a separate client under `ui/`, built with Node. **Build it once before starting the
server**, because `ui/dist/` is gitignored and is not in a fresh checkout:

```bash
cd ui && npm install --ignore-scripts && npm run build && cd ..
```

Node 18.19 or newer is required (`ui/package.json` states it). Then start the server and open the
page:

```bash
.venv/bin/python main.py
# then open the access link it prints, e.g. http://127.0.0.1:1337/auth?token=…
```

If you skip the build, `/engage` still returns the HTML shell but `app.js` and `app.css` are 404,
so you get an unstyled blank page. The server logs no error; build the client and reload. (The page
route answers 503 only if `ui/web/index.html` itself is missing, which it is not in a checkout.)

### Starting a scan from the workspace

The fastest path is **New scan** in the top bar: paste the IP addresses or CIDR ranges you are
authorized to scan (one per line, `#` comments allowed, or load a `.txt` file), pick a depth
(Quick / Standard / Deep), confirm authorization, and start. A new engagement is created for the
results, and services, advisories and ranked modules stream in. A bad line is reported with its
line number before anything runs, and a running scan can be canceled.

By default VulnMapAI runs in **single-user mode**: one local administrator, with no role switching
or seeded identities. Set `VULNMAPAI_SINGLE_USER=0` to bring the reviewer/owner/reader roles back
for a shared deployment.

### Bringing a saved run into the workspace

Open `http://localhost:1337/engage`, choose **From scan run…**, and pick a run. The
services, observations, ranked Metasploit candidates and advisories from that run appear as a
graph. Permitted assets are initialized from the run's recorded targets for labeling and reports;
you can add or import other targets on the graph afterward.

### What you can do from the GUI

- **Search and inspect.** Search by label, identifier or CVE; the node inspector shows provenance,
  source observations, evidence and history for whatever you select.
- **Record and review.** Advisories and Metasploit modules are recorded as *potential* findings.
  Confirming one needs supporting evidence or an explicit reviewer decision.
- **Run approved discovery.** From a target's Actions tab, start a non-intrusive nmap run: open
  ports, then service versions, then Metasploit candidate ranking and an advisory lookup — the same
  engine a batch scan uses. It exploits nothing, and a long scan can be canceled. The result is
  imported through the normal pipeline.
- **Run one Metasploit module.** From a technology's Actions tab, list the modules that mention it,
  then **Run this module** → **Authorize and run**. The evidence records the executed commands and
  Metasploit's own output; only a session that actually opens becomes a finding.
- **Generate reports.** Reports are built from an immutable snapshot, so publishing a version never
  changes when the findings behind it do.
- **Discuss a finding.** The inspector's **Chat** tab, after **Notes**, answers questions about the
  selected node using the configured `LLM_URL` model. The prompt is built on the server from the
  engagement's committed record: the node, what it links to, the evidence your role may read, its
  notes, recent activity and the engagement's findings. The reply is text, so the model cannot scan,
  propose a scan or a module run, but nothing touches a target until you approve it: the chat pauses
  and shows an **Approve / Reject** card for each network action, one at a time. It is unavailable,
  with a stated reason, when `LLM_URL` or `LLM_KEY` is unset.

Roles are enforced by the server: an operator can record, run and draft; a reviewer can publish; a
reader sees published reports only. Engagements live in `report/engage-db.json`, which is not
tracked.

### Both network operations are closed requests

Two workspace operations touch the network, and neither accepts a command. Approved discovery takes
a port count and two flags; a module run takes a node and one module path already in the local
index. Discovery and module runs refuse a hostname, which could resolve somewhere unintended.
There is no command or shell route.

The Chat tab is not a third: it is a read. Its request is one question plus the turns the client is
showing, the context comes from the committed document, and the reply is only ever rendered text.
A model-supplied module path or target in an answer is inert — nothing parses it back into an
action.

### Docker

`build/final_image/Dockerfile` is one self-contained, multi-stage build — no pre-published base
image to pull first, and nothing compiled from source. A Node stage runs `npm ci` and `npm run
build`; the application stage (`--target app`) starts from `kalilinux/kali-rolling`, installs nmap,
metasploit-framework and Python from Kali's own packages, `pip install`s the requirements into a
venv, and copies the built `ui/dist` in — so a container serves `/engage` fully styled with no Node
at runtime. The image sets `VULNMAPAI_DATA_DIR=/data` (mount a volume there), `VULNMAPAI_HOST=0.0.0.0`
(so the published port is reachable) and `VULNMAPAI_AUTH=local`. A `test` stage
(`docker build --target test …`) runs the offline test suite inside the image. Prefer the
`compose.yml` and `launch.sh`/`launch.ps1` above; they build the image, then wire the volume, the
loopback port and the access link for you.

### Building and testing the client

After changing anything under `ui/`:

```bash
cd ui && npm install --ignore-scripts && npm run build
```

`npm run typecheck` and `npm test` in `ui/` check the client and its own pure modules. The
service-side tests are part of the main suite:

```bash
.venv/bin/python -m pytest tests/ -q --ignore=tests/integration_test.py
```

`tests/test_engage_e2e.py` drives the real client in headless Chromium against a real server, so
it needs `pip install playwright` and a Chromium build; it skips itself when either is missing.

## Support
If you find any bugs or have feature requests, please open an issue detailing the bug or feature.

## Disclaimer
This application is intended for educational and lawful activities only. Users are responsible for ensuring all activities conform to applicable local, state, and federal laws and regulations. We assume no responsibility for any misuse or damage caused by this program.

## Acknowledgements
We would like to acknowledge the developers of the utilized libraries and tools, such as Metasploit and Nmap, for their significant contributions to the cybersecurity community.

