---
name: interactive-assessment-with-vulnmapai
description: Drive VulnMapAI's interactive assessment against a user-supplied IP or CIDR scope. The user gives natural-language instructions and confirms each network action. Use only when the user wants that conversational loop. A one-shot scan uses scan-with-vulnmapai instead.
license: MIT
metadata:
  author: davidalami
  homepage: https://github.com/davidalami/VulnMapAI
---

# Interactive assessment

Use this when the user wants to direct the assessment in natural language and answer each confirmation. A one-shot scan that writes a run directory under `report/` is `scan-with-vulnmapai`. Do not start this loop for that.

Run only against a scope the user named in this conversation. The scope is one or more IPs or CIDRs. Hostnames are rejected. If the user has not given a scope, ask for one. Do not reuse a target from another conversation.

## Start the session

Work from a VulnMapAI checkout. `.env` must already define `LLM_URL` and `LLM_KEY`. If either is missing, the planner prints `The planner could not be reached; no action was taken.` and leaves the network untouched. Ask the user for the values. Do not write keys into the repo.

```bash
.venv/bin/python main.py --interactive --scope 10.10.10.0/24
```

Use `python` only when `.venv/bin/python` does not exist. Repeat `--scope` for more than one network. Do not pass positional targets. Pass `--udp` or `--ipv6` only when the user asked for that scan. An IPv6 scope needs `--ipv6`. A scan uses the same two passes as a batch scan. Do not pass `--auto-approve` unless the user asked to skip the per-step confirmation. That flag removes the prompt only. The scope and any module allowlist are still enforced.

Omit `--authorize-module` unless the user names a module path that appears in a report or that this session has printed. Do not invent a path. Naming the path is not enough on its own: the tool runs it only when the discovered version confirms the module.

When `nmap` is missing, run the same arguments on the image. Do not override the entrypoint. If `quantumcrack/vulnmapai-final:latest` is not on the machine, tell the user. Do not build the image unless they ask. The session needs stdin open:

```bash
docker run --rm -i --env-file .env -v "$PWD":/app quantumcrack/vulnmapai-final:latest --interactive --scope 10.10.10.0/24
```

## Drive the prompts

The tool prints `attack> ` and waits for a natural-language instruction. Send the user's request in their words. Do not type a shell command. VulnMapAI's own model must answer with one JSON action, and the only accepted kinds are `scan`, `suggest_exploits`, `run_exploit`, `summarize`, and `finish`.

Before any action that touches the network, the tool asks `Run this action? [y/N]`. Anything other than `y` or `yes` is a no, including an empty line. Reply `y` only when the user has already approved that action in this conversation. Otherwise reply `n` and tell the user what was proposed.

An out-of-scope target is refused with no prompt. Do not rephrase the instruction to widen the scope.

`exit` or `quit` ends the session, and so does closing stdin. This mode does not write a run directory and does not start the viewer on port 1337. Summarize from the session output.
