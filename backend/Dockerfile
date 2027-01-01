# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests and source code so Cargo resolves against the
# canonical workspace root Cargo.lock (not a drifted standalone lockfile).
# Build context must be the repository root because backend/Cargo.toml depends
# on crates/firecrow-core (and workspace resolution requires all member crates).
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY backend ./backend

# Build release binary with optimization
RUN cargo build --release --locked -p firecrow-backend --bin firecrow-backend

# Runtime stage
FROM debian:bookworm-slim AS runner

WORKDIR /app

# Install runtime dependencies including docker CLI for containerized scanner execution
# F-G2-05: The bundled Docker CLI must speak API >= 1.44 (daemon MinAPIVersion).
# Debian bookworm's docker.io package is pinned to 20.10/24.0 (API 1.41/1.43),
# which is below the minimum. Download the official Docker CLI binary instead.
ARG DOCKER_CLI_VERSION=29.1.3
# Supply-chain guard (MED-16): never download an unverified Docker CLI tarball.
# Pass --build-arg DOCKER_CLI_SHA256=<verified-sha256> to install the Docker CLI
# for containerized scanner mode; leave empty for Docker-free native deployments
# (such as Render Free, SCANNER_EXECUTION_MODE=native).
# Verified upstream SHA-256 for docker-29.1.3.tgz (x86_64):
#   c019c608ba2bb009dd673f3230e4d743f36a78d36166c6c2444c05d0aa9ff0d9
ARG DOCKER_CLI_SHA256=""
RUN set -eu; \
    apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl; \
    rm -rf /var/lib/apt/lists/*; \
    if [ -n "${DOCKER_CLI_SHA256}" ]; then \
      curl -fsSL -o /tmp/docker.tgz \
        "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_CLI_VERSION}.tgz"; \
      echo "${DOCKER_CLI_SHA256}  /tmp/docker.tgz" | sha256sum -c -; \
      tar -xzf /tmp/docker.tgz -C /usr/local/bin --strip-components=1 docker/docker; \
      rm -f /tmp/docker.tgz; \
    else \
      echo "Skipping Docker CLI install: DOCKER_CLI_SHA256 not provided (native mode only)"; \
    fi

# Native scanner binaries for the docker-free execution mode
# (SCANNER_EXECUTION_MODE=native). Pinned to verified upstream releases with
# authentic SHA-256 checksums checked before installation — a swapped or
# corrupted download fails the build rather than shipping a tampered scanner.
# Semgrep (Python runtime) is NOT bundled in this free-tier image because its
# runtime footprint exceeds Render Free's 512 MB limit. Trivy is opt-in via
# --build-arg INSTALL_TRIVY=true (the unpacked binary is ~168 MB and its DB
# requires additional memory/disk). Unavailable scanners are reported as
# skipped / partial coverage, never clean. See docs/deployment/native-scanning.md.
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OSV_SCANNER_VERSION=2.7.0
ARG OSV_SCANNER_SHA256=160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b
ARG INSTALL_TRIVY=false
ARG TRIVY_VERSION=0.76.1
ARG TRIVY_SHA256=c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0
RUN set -eu; \
    curl -fsSL -o /tmp/gitleaks.tgz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks; \
    rm -f /tmp/gitleaks.tgz; \
    curl -fsSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64"; \
    echo "${OSV_SCANNER_SHA256}  /usr/local/bin/osv-scanner" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/osv-scanner; \
    if [ "${INSTALL_TRIVY}" = "true" ]; then \
      curl -fsSL -o /tmp/trivy.tgz \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
      echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c -; \
      tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy; \
      rm -f /tmp/trivy.tgz; \
      chmod 0755 /usr/local/bin/trivy; \
    else \
      echo "Skipping Trivy install: INSTALL_TRIVY=${INSTALL_TRIVY}"; \
    fi

# Create a dedicated non-root runtime user and application directories.
# Phase A (F1): the backend reaches Docker only through the mTLS channel
# (DOCKER_HOST=tcp://...:2376); it holds no Docker socket mount and needs no
# root privileges of its own. Numeric UID/GID so the identity survives image
# rebuilds and user-namespace remapping. No over-broad permission workarounds:
# owned directories carry the ownership instead.
RUN groupadd --system --gid 10001 firecrow \
    && useradd --system --uid 10001 --gid firecrow --no-create-home \
        --shell /bin/false firecrow \
    && mkdir -p /app/workspace/storage /app/workspace/reports /app/workspace/temp /app/workspace/scans /app/scanners/semgrep \
    && chown -R 10001:10001 /app/workspace /app/scanners \
    # T1 (mTLS): the backend connects to the Docker daemon over TLS. The
    # client certificate is mounted read-only at /etc/firecrow/docker-tls.
    && mkdir -p /etc/firecrow/docker-tls \
    && chown -R 10001:10001 /etc/firecrow/docker-tls

# Copy compiled binary from builder
COPY --from=builder /app/target/release/firecrow-backend /usr/local/bin/firecrow-backend

# Copy migrations and scanner rulepack
COPY --from=builder /app/backend/migrations /app/migrations
COPY --from=builder /app/backend/scanners /app/scanners

ENV HOST=0.0.0.0
# Default only: Render injects the real runtime PORT at deploy time and the
# Rust service reads it (config crate Environment source, no prefix). Local
# `docker run`/compose without an explicit -e PORT keeps working on 8000.
ENV PORT=8000
ENV CONTAINER=true

EXPOSE 8000

# Shell form (not exec/JSON form) so $PORT expands at container runtime:
# probes /api/v1/health/ready so DB outages or missing/unvalidated security
# invariants fail the health check (HTTP 503) rather than reporting healthy.
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
  CMD sh -c 'curl -f http://localhost:${PORT:-8000}/api/v1/health/ready || exit 1'

# Phase A (F1): never root. Port 8000 needs no privilege; the workspace the
# backend writes to is owned by this user (see above).
USER 10001:10001

CMD ["firecrow-backend"]
