# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# One self-contained image. Build it straight from a clean checkout:
#
#   docker compose build            # or ./launch.sh, which builds then starts it
#   docker build -f build/final_image/Dockerfile --target app -t vulnmapai:latest .
#
# There is no pre-published base image to pull first, and nothing is compiled
# from source: Kali already ships nmap, metasploit-framework and a current
# Python as packages, so the build is just "apt install" + "pip install".
# ---------------------------------------------------------------------------

# Stage 1 — build the browser client, so /engage is served styled with no Node at runtime.
FROM node:20-bookworm-slim AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --ignore-scripts
COPY ui/ ./
RUN npm run build

# Stage 2 — the application image.
FROM kalilinux/kali-rolling AS app
ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH \
    VULNMAPAI_DATA_DIR=/data \
    VULNMAPAI_HOST=0.0.0.0 \
    VULNMAPAI_SINGLE_USER=1 \
    VULNMAPAI_AUTH=local

# Runtime tools from Kali's own repos (no kali-linux-default: that metapackage is
# gigabytes of tools this product never calls). openvpn + iproute2 are only for
# connecting a practice lab (HackTheBox/TryHackMe) from inside the container.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        nmap metasploit-framework \
        openvpn iproute2 ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# A dedicated venv keeps pip off Kali's externally-managed system Python (PEP 668).
RUN python3 -m venv /opt/venv && pip install --upgrade pip

WORKDIR /app
# Install Python deps first so a source-only change does not re-run pip.
COPY requirements.txt ./
RUN pip install -r requirements.txt

# The application source. .dockerignore keeps out report/, .env, .git, the venv
# and node_modules; copying the tree wholesale means adding or renaming a package
# never silently breaks this build.
COPY . .
# The built client from the UI stage, so /engage loads with no Node runtime here.
COPY --from=ui /ui/dist ./ui/dist

# All mutable state lives on the mounted volume, never baked into a layer.
RUN mkdir -p /data/report
EXPOSE 1337
ENTRYPOINT ["python", "/app/main.py"]

# Stage 3 — optional: run the test suite during a build (CI uses `--target test`).
# Not built by `docker compose` or `./launch.sh`, which target the `app` stage.
FROM app AS test
# The runtime defaults the app stage sets (auth on, single-user, /data) must not leak into the
# suite — the tests assume a clean environment, as a developer's checkout has. The browser e2e
# needs Node + Chromium, which this image does not carry; the rest runs offline.
RUN env -u VULNMAPAI_AUTH -u VULNMAPAI_SINGLE_USER -u VULNMAPAI_DATA_DIR -u VULNMAPAI_HOST \
    python -m pytest -q --ignore=tests/test_engage_e2e.py
