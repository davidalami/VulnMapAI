---
name: scan-with-vulnmapai
description: Run a VulnMapAI network assessment against an IP or CIDR the user named. Nmap discovers services, Metasploit candidates are ranked, and the JSON report is written to report/. Use when the user asks to scan, assess, or read a VulnMapAI report for a host or subnet. A conversational confirm-each-step loop is a different skill.
license: MIT
metadata:
  author: davidalami
  homepage: https://github.com/davidalami/VulnMapAI
---

# Scan a host with VulnMapAI

VulnMapAI scans network hosts. It does not review a source tree, a URL, or an API spec. For a conversational session where the user confirms each step, use `interactive-assessment-with-vulnmapai` instead of this skill.

Run only against a target the user named in this conversation. Ask for the IP or CIDR if they have not given one.

## Before you start

Work from a VulnMapAI checkout. If this conversation is not already in that repo, ask the user for the checkout path. Do not clone the repo or install nmap or Metasploit yourself.

`.env` in that checkout must define `LLM_URL` and `LLM_KEY` (see `.env.example`). If either is missing, the report writer prompts on stdin while preparing the first report, and that prompt never times out. Set both before you start. Do not write keys into a tracked file. `BASETEN_API_KEY` is optional. Without it, candidate order falls back to the local name and description score and the scan still finishes.

## Run the scan

Prefer the local interpreter when `nmap` is on `PATH`:

```bash
.venv/bin/python main.py --scope <ip-or-cidr> --top_ports 500
```

`--scope` is required. Repeat it for more than one network. It accepts IPs and CIDRs and rejects hostnames. Do not pass positional targets. Pass `--udp` or `--ipv6` only when the user asked for that scan. An IPv6 scope needs `--ipv6`.

Use `python` only when `.venv/bin/python` does not exist.

When `nmap` is missing, run the published image from the checkout. Its entrypoint is already `python /app/main.py`, so the flags append. Do not override the entrypoint to bash. If `quantumcrack/vulnmapai-final:latest` is not on the machine, tell the user. Do not build the image unless they ask.

```bash
docker run --rm --env-file .env -v "$PWD":/app -e VULNMAPAI_HOST=0.0.0.0 -p 127.0.0.1:1337:1337 quantumcrack/vulnmapai-final:latest --scope <ip-or-cidr> --top_ports 500
```

`--top_ports` defaults to 300 and must be from 1 through 8367. Omit `--authorize-module`. Without that flag the run ranks candidates and launches nothing.

Start the command in the background. After the run is written the process stays up and serves http://localhost:1337/. A still-running process is the normal end state, not a hang. Stop the process when the user is done with the viewer.

Pass `--no-serve` when the user does not want the page. The process then writes the run and exits. Exit 0 means the scan finished. A non-zero exit means it failed.

To reopen a saved run without scanning, run `.venv/bin/python main.py --serve`. Pass the run directory name to open that run: `.venv/bin/python main.py --serve <run-directory>`. `--serve` does not take `--scope` and does not start a scan. Use it when the user asks to read an earlier report. Do not scan again just to reopen yesterday's run.

## Read the report

Each scan is a new directory under `report/`. Older directories are kept. `run.json` records `targets`, `start`, `finish`, and `status` (`running`, `completed`, or `failed`). It also records `coverage`, one row per host the scan checked, and `summary`, written from those rows and the stored advisories. A host with no open ports still has a coverage row. Each row records the ports requested, the ports that were open, whether the advisory lookup ran or was skipped and why, and whether ranking used Baseten or the local heuristic. The run directory also holds the nmap XML from the port scan and from the version scan. Read a run only after `status` is `completed` or `failed`. The directory this command wrote is the one with the latest `start`. Read `summary` and `coverage` before treating a run with no service files as a clean result.

One JSON file is written per discovered service, named `<host>_<port>.json` for TCP, for example `10.0.0.5_80.json`, and `<host>_<port>_udp.json` for UDP. The file appears only after its payload is complete. A host outside `--scope` is not written.

Each service file has these keys:

| Key | What to tell the user |
|---|---|
| `title` | Product and version. |
| `finding` | The record for this service. `identity` is host, port, protocol, product, version, nmap script output, and the CPE nmap reported. `candidates` is the ranked module list, best first, each with `path`, `version_confirmed`, and `relevance`. `advisory_ids` names records stored in `run.json`. `advisory_reason` says why a lookup produced nothing. `advisory_match` says when a version-less CPE match may be broader than the service. `status` is `ranked`, `version-confirmed`, or `executed`. `proof_of_concept` is null unless an authorized module returned a session. |
| `discoveries`, `advise` | Model prose. Name a vulnerability only when its id appears in `finding.advisory_ids` and `run.json` has the record, and put that record's URL next to the id. |
| `full_discovery_result` | The nmap result for this service, including host and port. |

`version_confirmed` means the discovered version text appears in the module. It is not permission to run it.

The advisory records themselves are in `run.json` under `advisories`, keyed by host, each with the `ports` where it matched. `finding.advisory_ids` may be empty. Say so, and give `advisory_reason` when it is set. If `advisory_match` is set, say that the CPE had no version and the match may be broader than this service. Do not fill the gap with vulnerabilities the model mentioned but the lookup did not return. With no CVE id, the lookup uses the CPE first and falls back to a keyword search.

Tell the user what the coverage rows say. A skipped lookup, a ranking that used the local heuristic, and a host with no open ports are part of the result. Do not infer those from a missing service file or from the log.

The viewer lists earlier runs and can compare two of them at `/compare`. A compare reports ports that opened or closed, versions that changed, advisories that appeared or disappeared, and modules that became version-confirmed or stopped matching.

If the user then names a module path that appears in `finding.candidates` and asks to run it, that is a second invocation with `--authorize-module <path>` repeated for each path they named. If they ask to run all eligible ranked modules at once, re-run with `--authorize-all-modules` instead (not combined with `--authorize-module`). That run keeps the ranked candidates and adds `proof_of_concept` only if a session actually opened. Do not add these flags because a rank was high, and do not invent a path or a shell command.
