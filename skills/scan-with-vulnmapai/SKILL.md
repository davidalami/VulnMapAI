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

`.env` in that checkout must define `LLM_URL` and `LLM_KEY` (see `.env.example`). If either is missing, the report writer prompts on stdin while saving the first report, and that prompt never times out. Set both before you start. Do not write keys into a tracked file. `BASETEN_API_KEY` is optional. Without it, candidate order falls back to the local name and description score and the scan still finishes.

## Run the scan

Prefer the local interpreter when `nmap` is on `PATH`:

```bash
.venv/bin/python main.py <ip-or-cidr> --top_ports 500
```

Use `python` only when `.venv/bin/python` does not exist.

When `nmap` is missing, run the published image from the checkout. Its entrypoint is already `python /app/main.py`, so the target and flags append. Do not override the entrypoint to bash. If `quantumcrack/vulnmapai-final:latest` is not on the machine, tell the user. Do not build the image unless they ask.

```bash
docker run --rm --env-file .env -v "$PWD":/app -p 1337:1337 quantumcrack/vulnmapai-final:latest <ip-or-cidr> --top_ports 500
```

`--top_ports` defaults to 300 and must be from 1 through 8367. Omit `--authorize-module`. Without that flag the run ranks candidates and launches nothing.

Start the command in the background. After the reports are written the process stays up and serves http://localhost:1337/. A still-running process is the normal end state, not a hang. Read `report/*.json` once the files exist. Stop the process when the user is done with the viewer.

## Read the report

A scan deletes every `report/*.json` before it writes new ones. Do not summarize a file left from an earlier run.

One file is written per discovered service. The filename is the product and version joined by a space, such as `Apache httpd 2.4.49.json`. Two hosts advertising the same product and version share that filename, so the file holds the last one written. Use `full_discovery_result` for the host and port that file actually describes.

Each file has these keys:

| Key | What to tell the user |
|---|---|
| `title` | Product and version. |
| `exploits` | Ranked module lines. A line looks like `unix/ftp/proftpd_modcopy_exec [version-confirmed]` or `[service-only (unconfirmed)]`. Order is the ranking. `version-confirmed` means the discovered version text appears in the module. It is not permission to run it. |
| `evidence` | Advisory records retrieved before the model wrote anything. Each record has `id`, `source` (`nvd`, `osv`, or `ghsa`), `url`, `title`, `summary`, and `references`. |
| `discoveries`, `advise` | Model prose. Name a vulnerability only when `evidence` contains it, and put that record's URL next to the id. |
| `full_discovery_result` | The nmap result for this service, including host and port. |

`evidence` may be empty. Say so. Do not fill the gap with vulnerabilities the model mentioned but the lookup did not return.

If the user then names a module path that appears in `exploits` and asks to run it, that is a second invocation with `--authorize-module <path>` repeated for each path they named. That invocation replaces `exploits` with success lines for modules that ran, and drops the ranked list. Do not add the flag because a rank was high, and do not invent a path or a shell command.
