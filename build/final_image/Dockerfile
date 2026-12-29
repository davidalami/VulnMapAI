# Use appropriate base image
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

# Scan results are never copied from the build machine; mount a volume here to keep them.
RUN mkdir -p report

# A published port cannot reach a loopback listener inside the container.
ENV VULNMAPAI_HOST=0.0.0.0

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

