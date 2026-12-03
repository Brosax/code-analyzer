# The analyzer in a container with no network: built from the repository root,
#   docker build -f deploy/sandbox/Dockerfile -t code-analyzer-sandbox .
# compose.yaml runs it with network_mode "none"; the one way out is a unix socket to the bridge
# (Caddyfile), which forwards /litellm/* to the model gateway and nothing else.
FROM ubuntu:24.04

# cppcheck 2.13.0 and splint 3.1.2 from Ubuntu 24.04 (the versions the host uses); gcc 13 for
# -fanalyzer, with libc6-dev because --no-install-recommends leaves out the C library headers every
# upload includes; socat joins the loopback ports inside the container to the bridge's unix sockets.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv cppcheck splint gcc libc6-dev socat \
 && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE /src/
COPY code_analyzer /src/code_analyzer
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir /src flawfinder==2.0.20 \
 && rm -rf /src

COPY deploy/sandbox/entrypoint.sh /usr/local/bin/sandbox-entrypoint
RUN chmod 0755 /usr/local/bin/sandbox-entrypoint

# Settings, uploaded sources and evaluations live in /data (a host directory, never the host's
# ~/.code-analyzer); the root filesystem is mounted read-only.
ENV PATH=/opt/venv/bin:$PATH \
    CODE_ANALYZER_HOME=/data \
    HOME=/tmp \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
WORKDIR /data
ENTRYPOINT ["sandbox-entrypoint"]
CMD ["web"]
