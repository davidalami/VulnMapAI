# VulnMapAI — Agent Guide

This file is for coding agents that run VulnMapAI or work in this repo. VulnMapAI scans hosts with nmap, ranks Metasploit candidates, and writes a JSON report. It does not test web apps, APIs, or source trees.

Installable workflows, for this checkout or another project:

```bash
npx skills add davidalami/VulnMapAI
```

- `scan-with-vulnmapai` — unattended scan. This is the default. Full steps in `skills/scan-with-vulnmapai/SKILL.md`.
- `interactive-assessment-with-vulnmapai` — conversational loop with a confirmation prompt. Use it only when the user asks for that loop. Full steps in `skills/interactive-assessment-with-vulnmapai/SKILL.md`.

Run both commands from a VulnMapAI checkout. `LLM_URL` and `LLM_KEY` must already be in `.env`. During a batch scan a missing value blocks on `input()` while the first report is saved. During an interactive session the planner prints that it could not be reached and takes no action.

## Batch scan

```bash
.venv/bin/python main.py <ip-or-cidr> --top_ports 500
```

Use `python` only when `.venv/bin/python` is absent. If `nmap` is missing, use the image instead of installing it. The image entrypoint is `python /app/main.py`, so arguments append. Do not replace the entrypoint with bash.

```bash
docker run --rm --env-file .env -v "$PWD":/app -p 1337:1337 quantumcrack/vulnmapai-final:latest <ip-or-cidr> --top_ports 500
```

The process stays up after the scan and serves http://localhost:1337/. Read `report/*.json` while it is running.

Each scan deletes every `report/*.json` first, then writes one file per service. The filename is the product and version, so two hosts with the same service share one file. Read the files this run wrote.

The payload keys are `title`, `exploits`, `discoveries`, `advise`, `evidence`, and `full_discovery_result`. Summarize from `evidence` and the ranked `exploits`. A high rank does not authorize execution.

## Interactive assessment

```bash
.venv/bin/python main.py --interactive --scope <cidr-or-ip>
```

`--scope` is required and is the only target list. It accepts IPs and CIDRs. Hostnames are rejected. The session prompts `y/N` before each network action and treats anything other than `y` or `yes` as no. Do not pass `--auto-approve` unless the user asked to skip that prompt. This mode does not write `report/*.json` and does not start the viewer.

## Safety

- Scan only a target the user named in this conversation.
- Omit `--authorize-module` unless the user names a module path that already appears in a report. Without it, the run scans and ranks and launches nothing.
- Do not invent a shell command for VulnMapAI to run. In the interactive loop the tool's model must reply with one of `scan`, `suggest_exploits`, `run_exploit`, `summarize`, or `finish`.
- Do not write API keys into the repo. `.env` is gitignored.
