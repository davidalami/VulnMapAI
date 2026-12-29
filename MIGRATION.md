# Upgrading to the browser-only VulnMapAI

This release is a **breaking change**: the command line and the server-rendered report viewer are
gone. Everything is done in the browser now. The last command-line version is tagged `cli-final-v1`.

Your data is safe and reused. Existing scan runs under `report/` are not touched: the workspace
lists them under **From scan run…** and **Compare runs**, and you can import any of them into an
engagement. The workspace database and settings are read in place.

## Where each command-line flag went

| Command line (old) | In the browser (now) |
|---|---|
| `main.py --scope <ip/cidr> --top_ports <n>` | **New scan** → paste targets, pick a depth (Quick/Standard/Deep or a custom port count) |
| multiple `--scope` | one target per line in the New-scan box (a `.txt` file can be loaded) |
| `--udp`, `--ipv6` | **New scan → Advanced** |
| `--authorize-module <path>` | a technology's **Actions → Run this module → Authorize and run** |
| `--authorize-all-modules` | removed: modules run one at a time, each confirmed by you |
| `--interactive` | the workspace itself, plus the inspector **Chat** tab (it pauses for your approval before any live action) |
| `--serve` / `--serve <run>` | just open the app; use **From scan run…** to read a saved run |
| the report viewer at `/` | the Engage graph, table and node inspector; **Compare runs** for a diff |
| `.env` `LLM_URL`/`LLM_KEY`/keys | **Settings** (the wrench), or still the environment |
| `npx skills add …` (coding-agent skills) | removed; the tool is browser-only |

## Running it now

```bash
./launch.sh            # Docker: start and open the browser at the access link
# or from source:
cd ui && npm ci && npm run build && cd ..
.venv/bin/python main.py   # then open the access link it prints
```

State lives under `VULNMAPAI_DATA_DIR` (default the checkout's `report/`); point a volume there to
keep it. Access protection, single-user mode and the listen address are environment settings — see
the README.
