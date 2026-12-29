# ---------------------------------------------------------------------------
# UI build stage: produce ui/dist so /engage is served styled, with no Node at runtime.
# ---------------------------------------------------------------------------
FROM node:20-bookworm-slim AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --ignore-scripts
COPY ui/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# Application image.
# ---------------------------------------------------------------------------
FROM quantumcrack/vulnmapai-base:0.1 as base

# Copy scripts into the container
WORKDIR /app
COPY advising ./advising
COPY attack ./attack
COPY engage ./engage
COPY exploit ./exploit
COPY orchestration ./orchestration
COPY recon ./recon
COPY resources ./resources
COPY ui ./ui
COPY utils ./utils
COPY webapp ./webapp
COPY config.py .
COPY constants.py .
COPY main.py .
COPY rebuild_msf_index.py .
COPY requirements.txt .

# The built client from the UI stage, so /engage loads without a Node runtime here.
COPY --from=ui /ui/dist ./ui/dist

# All mutable state lives on one mounted volume, never baked into a layer.
RUN mkdir -p /data/report
ENV VULNMAPAI_DATA_DIR=/data \
    VULNMAPAI_HOST=0.0.0.0 \
    VULNMAPAI_SINGLE_USER=1 \
    VULNMAPAI_AUTH=local

# Install Python libraries
RUN python -m pip install -r requirements.txt

# Set the script as the entrypoint
ENTRYPOINT ["python", "/app/main.py"]

FROM base as test

# copy the test files
COPY tests ./tests

# run pytest tests
RUN pytest -svv

# Go back to the base image
FROM base as prod

