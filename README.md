# VulnMapAI
VulnMapAI combines the power of nmap’s detailed network scanning with the natural language processing capabilities of a self-hosted (or any OpenAI-compatible) large language model to generate comprehensive and intelligible vulnerability reports. It aims to facilitate the identification and understanding of security vulnerabilities.

## Features
- **Automated Network Scanning:** Uses Nmap for automated discovery and scanning of systems.
- **Exploit Suggestions:** Offers suggestions for potential exploits based on discovered services and versions.
- **Report Generation:** Creates comprehensive reports based on discovery and suggested exploits.
- **Metasploit Integration:** Integrates with Metasploit for searching and verifying exploits.
- **Multi-Process Scanning:** Leverages multi-process capabilities for efficient network scanning.

## Quickstart (Docker)

One command gets a browser-only scanner, with the UI built in and access protection on:

```bash
./launch.sh          # macOS/Linux — starts VulnMapAI and opens the browser at its access link
```

On Windows, run `launch.ps1` in PowerShell. Both start `docker compose`, wait for health, and open
the one-time access link the server prints. State (scan runs, the workspace, settings) lives on the
`vulnmapai-data` volume; the port is published on `127.0.0.1` only. To scan a practice target, start
the optional demo with `docker compose --profile demo up -d` and scan its container address.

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
The `.env` is loaded automatically at startup. If `LLM_URL` or `LLM_KEY` is missing, you will be prompted for it.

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

The shortlist is still the local module index: a module is sent only when its name or description mentions the discovered service. Product labels and module text rarely agree word for word — nmap reports `OpenSSH` while a module says `SSH`, and `Samba smbd` matches nothing as one string — so the label's parts are matched too, against module names and paths only. A part the index itself uses as a path segment (`ssh`, `ftp`, `smb`) is kept; a part that names a category (`http`, which most modules are filed under) is not. The index is larger than one request (128 questions), and the model is not allowed to name a module path of its own. `version_confirmed` stays a text match against the module. A high probability does not authorize execution. `--authorize-module` and that version match are still required before anything runs.

Set `BASETEN_API_KEY` in `.env`. `BASETEN_MODEL` defaults to `decision-models/baseten-mammoth-27b-latest`. Each question fits in the model's 16,000-token context. Input is billed at $0.10 per million tokens; the answer is not billed. If the key is missing, or the request fails, ranking falls back to the local name/description score and the scan continues.

### Usage
#### For hackers:
- Run the image (command crafted to use against HackTheBox/TryHackMe machines)
```
docker run -it \
    --env-file .env \
     -v $(pwd):/app \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --cap-add NET_ADMIN \
    --cap-add SYS_MODULE \
    --device /dev/net/tun:/dev/net/tun \
    -e VULNMAPAI_HOST=0.0.0.0 \
    --entrypoint=/bin/bash -p 127.0.0.1:1337:1337 quantumcrack/vulnmapai-final:latest
```
- Run `tmux`, then `openvpn lab_your_username.ovpn`, then `Ctrl+b` and `d`, you should be back to the main terminal
- Run ```python main.py --scope TRYHACKME_MACHINE_IP --top_ports 500```. Happy hacking!

#### For developers:
- Clone the project and change directory ```git clone https://github.com/davidalami/VulnMapAI.git && cd ./VulnMapAI```
- Build the image ```DOCKER_BUILDKIT=1 docker build -f build/final_image/Dockerfile -t quantumcrack/vulnmapai-final:latest .```
- Run the image in interactive mode, passing your LLM settings via the `.env` file (see [LLM configuration](#llm-configuration))
```docker run -it --entrypoint=/bin/bash --env-file .env  -v $(pwd):/app -e VULNMAPAI_HOST=0.0.0.0 -p 127.0.0.1:1337:1337 quantumcrack/vulnmapai-final:latest ```
- Pass an IP or CIDR with `--scope`, like ```python main.py --scope 127.0.0.1 --top_ports 500``` and make yourself a coffee!

#### Active exploitation (opt-in)
Two passes, so you never guess module paths:

1. **Discover (default):** no `--authorize-module` — scans and ranks candidates ([Candidate ranking](#candidate-ranking)) into the report at http://localhost:1337/, but launches nothing.
   ```
   python main.py --scope TRYHACKME_MACHINE_IP --top_ports 500
   ```
2. **Authorize:** copy a candidate's path (shown as `module/path [version-confirmed]`) and re-run to execute it (repeatable), or authorize every eligible ranked candidate at once:
   ```
   python main.py --scope TRYHACKME_MACHINE_IP --top_ports 500 --authorize-module unix/ftp/proftpd_modcopy_exec
   python main.py --scope TRYHACKME_MACHINE_IP --top_ports 500 --authorize-all-modules
   ```
Only version-confirmed exploits and ranked auxiliaries are executed. `--authorize-all-modules` cannot be combined with `--authorize-module`.

#### Accessing the report
Once the scanning process completes, the web application powered by Flask becomes accessible.
You can view the generated report by opening your web browser and navigating to http://localhost:1337/.
The server has no login and can launch modules, so it listens on `127.0.0.1` only. Set `VULNMAPAI_HOST` to listen elsewhere, and do that only on a network you trust. Inside a container it must be `0.0.0.0`; publish the port as `127.0.0.1:1337:1337` to keep it on your machine.
The page lists every scan kept under `report/` and opens the latest. Each scan is its own directory: `run.json` records the targets, the start and finish times, and a status of `running`, `completed`, or `failed`. It also records one coverage row per host the scan checked, including a host with no open ports, and a summary written from those rows and the stored advisories. Each row says which ports were requested, which were open, whether the advisory lookup ran or was skipped and why, and whether ranking used Baseten or the local heuristic. Each TCP service is a `<host>_<port>.json` file, and each UDP service is a `<host>_<port>_udp.json` file, written only after its contents are complete. The same directory keeps the nmap XML from both scan passes. Older scans stay on disk. Pass `--no-serve` to write the run and exit instead of leaving the viewer up. The process exits 0 when the scan finished and non-zero when it failed.

To reopen a saved scan without scanning again:

```
python main.py --serve
python main.py --serve 20261220T095419439000Z
```

`--serve` does not take `--scope`. The page lists earlier runs with start, targets, and status. Compare two runs to see ports that opened or closed, versions that changed, advisories that appeared or disappeared, and modules that became version-confirmed or stopped matching.

A scan finds open ports first, with a host timeout and a retry cap, then runs version detection and scripts only on those ports, with a script timeout. `--udp` and `--ipv6` are off by default and use the same bounds. An IPv6 `--scope` is refused unless `--ipv6` is set. After the banner, a follow-up check runs only when its name is on the fixed allowlist and nmap already named a matching service on that host and port. The model does not supply the nmap command.

#### Asking questions about a report
Each report page has an **Ask about this report** form. Type a question and the answer appears inline,
without reloading the page. Answers are generated by the same LLM configured through `LLM_URL`/`LLM_KEY`,
using only the report you are looking at as context, so nothing about your scan leaves the machine beyond
that one configured endpoint. If no LLM is configured the form reports that Q&A is unavailable and the
report itself still renders normally.

#### Interactive attack mode
Instead of one batch pass, you can drive the assessment in natural language while keeping control of
what actually runs:
```
python main.py --interactive --scope 10.10.10.0/24
```
Then just describe what you want:
```
attack> scan the box
attack> what did you find?
attack> list exploits for 10.10.10.5:21
attack> run the proftpd module
```

How the safety model works:

- **You define the scope, not the model.** `--scope` is required and accepts CIDRs/IPs (repeatable).
  Every action is checked against it, and anything outside it is refused outright rather than offered
  for confirmation. Hostnames are rejected because a DNS lookup could point outside the scope.
- **The model only proposes.** Its reply must be one JSON action from a closed vocabulary
  (`scan`, `suggest_exploits`, `run_exploit`, `summarize`, `finish`). There is no free-form command and
  no shell is ever built, so a prompt injection can at worst produce a refusal.
- **Every action passes a deterministic policy.** The executor re-checks the policy itself before acting,
  so the guarantee does not depend on the caller.
- **Execution stays opt-in.** `run_exploit` only works for modules you named with `--authorize-module`,
  the discovered version must confirm the module applies, and by default each action is shown for a
  `y/N` confirmation (default is No).
- **`--auto-approve`** skips the confirmation prompt for in-scope actions. The scope and the module
  allowlist are still enforced, because those are authorizations you gave up front.

```
python main.py --interactive --scope 10.10.10.0/24 --authorize-module unix/ftp/proftpd_modcopy_exec
```

#### Use from a coding agent

Claude Code, Cursor, and Codex can run a scan or an interactive assessment without you typing the commands. From this repo, or from another project:

```bash
npx skills add davidalami/VulnMapAI
```

Agents working in this checkout also read [AGENTS.md](AGENTS.md). The default skill is a batch scan that writes a run directory under `report/`. The interactive loop is a separate skill and waits for confirmation before each network action.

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
.venv/bin/python main.py --serve
# open http://localhost:1337/engage
```

`--serve` never scans. It opens the viewer on the latest run, or the run id you name (the
directory name under `report/`, not a path):

```bash
.venv/bin/python main.py --serve 20261222T070551360051Z
```

To scan and then land in the workspace in one go, run a batch scan without `--no-serve`; the
viewer stays up when the scan finishes:

```bash
.venv/bin/python main.py --scope 10.10.10.0/24 --top_ports 500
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

`build/final_image/Dockerfile` is multi-stage: a Node stage runs `npm ci` and `npm run build`, and
the application image copies the built `ui/dist` in, so a container serves `/engage` fully styled
with no Node at runtime. The image sets `VULNMAPAI_DATA_DIR=/data` (mount a volume there),
`VULNMAPAI_HOST=0.0.0.0` (so the published port is reachable) and `VULNMAPAI_AUTH=local`. Prefer the
`compose.yml` and `launch.sh`/`launch.ps1` above; they wire the volume, the loopback port and the
access link for you.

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

