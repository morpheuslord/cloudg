# ═══════════════════════════════════════════════════════════════════
# CloudG: multi-stage Dockerfile, builds for linux/amd64 and linux/arm64
# ═══════════════════════════════════════════════════════════════════
# Layer strategy (fastest → slowest to change):
#   1. scanners: Prowler, Checkov, Trivy (rarely changes, cached)
#   2. deps: Python dependencies from uv.lock (changes with deps)
#   3. app: source code + templates (changes every edit, <5s rebuild)
#
# Every image below is pinned by tag and multi-arch digest, so a build
# never pulls something nobody reviewed. Dependabot bumps the FROM lines.
# ═══════════════════════════════════════════════════════════════════

# ── Pinned images ──
# All three stages start from this one base, so a bump is a one-line change
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv


# ── Stage 1: Security Scanners (heavy, rarely changes) ──
FROM base AS scanners

# The scanner versions are pinned, with every dependency and its hash, in
# deploy/requirements/*.txt; these two must match them (checked below)
ARG PROWLER_VERSION=5.53.0
ARG CHECKOV_VERSION=3.4.14

# hadolint ignore=DL3008 -- Debian slim package versions rotate out of the
# archive; pinning them breaks rebuilds without improving reproducibility here
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ libffi-dev && \
    rm -rf /var/lib/apt/lists/*

COPY deploy/requirements/prowler.txt deploy/requirements/checkov.txt /tmp/requirements/

# Each scanner in its own venv, installing exactly the hash-pinned files: pip
# refuses any package, version or download whose hash is not listed. A version
# ARG that no longer matches its file fails the build instead of being ignored.
# --no-deps because each file already lists every package, including the
# security overrides from deploy/requirements/overrides.in that replace a
# scanner's own exact pin; resolving again would reject those.
RUN grep -q "^prowler==${PROWLER_VERSION} " /tmp/requirements/prowler.txt || \
        { echo "PROWLER_VERSION ${PROWLER_VERSION} is not the version in deploy/requirements/prowler.txt" >&2; exit 1; } && \
    python -m venv /opt/prowler && \
    /opt/prowler/bin/pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements/prowler.txt

RUN grep -q "^checkov==${CHECKOV_VERSION} " /tmp/requirements/checkov.txt || \
        { echo "CHECKOV_VERSION ${CHECKOV_VERSION} is not the version in deploy/requirements/checkov.txt" >&2; exit 1; } && \
    python -m venv /opt/checkov && \
    /opt/checkov/bin/pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements/checkov.txt


# ── Stage 2: Python Dependencies (changes only when uv.lock changes) ──
FROM base AS deps

WORKDIR /build

# hadolint ignore=DL3008 -- see the scanners stage
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ libffi-dev && \
    rm -rf /var/lib/apt/lists/*

COPY --from=uv /uv /usr/local/bin/uv

# Install exactly what uv.lock pins, hash-checked. --frozen reads the lock
# as-is and never re-resolves (not --locked: publish.yml stamps the release
# version into pyproject.toml first, and CI already checks the lock is current).
COPY pyproject.toml uv.lock ./
RUN uv export --frozen --no-dev --no-emit-project \
        --extra aws --extra azure --extra gcp -o /tmp/requirements.txt && \
    uv pip install --system --no-cache --require-hashes -r /tmp/requirements.txt


# ── Stage 3: Application (changes every code edit, instant rebuild) ──
FROM base

WORKDIR /app

# hadolint ignore=DL3008 -- see the scanners stage
RUN apt-get update && apt-get install -y --no-install-recommends \
    graphviz libffi8 && \
    rm -rf /var/lib/apt/lists/*

# Python packages and uv from the deps stage
COPY --from=deps /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=deps /usr/local/bin /usr/local/bin

# Scanners: the full venvs keep their own site-packages intact. Trivy comes
# from its pinned image; BuildKit picks the binary for the target platform.
COPY --from=scanners /opt/prowler /opt/prowler
COPY --from=scanners /opt/checkov /opt/checkov
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# Put 'checkov' and 'prowler' on PATH
RUN ln -sf /opt/prowler/bin/prowler /usr/local/bin/prowler && \
    ln -sf /opt/checkov/bin/checkov /usr/local/bin/checkov

# Fail the build if any scanner is broken
RUN prowler --version && checkov --version && trivy --version

# ── Everything below here rebuilds on every code change (fast) ──

# Copy source code last: only this layer busts cache on code edits
# (templates, rules and policies ship inside the cloudg package)
COPY cloudg/ ./cloudg/
COPY pyproject.toml README.md ./
# The package readme rendered on PyPI (pyproject's readme), and the two
# references the MCP cloudg://docs resources serve (force-included into the
# wheel): hatchling refuses to build without any of them
COPY docs/PYPI.md docs/DOCUMENTATION.md docs/INVENTORY_REFERENCE.md ./docs/

# Install cloudg itself; its dependencies came from the lock in stage 2
RUN uv pip install --system --no-cache --no-deps .

# Reports output directory
RUN mkdir -p /app/reports

# Run as a non-root user (CKV_DOCKER_3); scanners keep their caches in HOME
RUN useradd --create-home --shell /usr/sbin/nologin cloudg && \
    chown -R cloudg:cloudg /app
USER cloudg
ENV HOME=/home/cloudg

# The CLI is the only surface, so a version probe is the health signal (CKV_DOCKER_2)
HEALTHCHECK --interval=5m --timeout=30s CMD ["cloudg", "--version"]

# OCI labels last, so a new version or commit does not bust the layer cache.
# publish.yml passes both as build args.
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="cloudg" \
      org.opencontainers.image.description="Multi-cloud infrastructure mapping, knowledge graphs and security intelligence for AWS, Azure and GCP" \
      org.opencontainers.image.source="https://github.com/morpheuslord/cloudg" \
      org.opencontainers.image.url="https://github.com/morpheuslord/cloudg" \
      org.opencontainers.image.documentation="https://morpheuslord.github.io/cloudg/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENTRYPOINT ["cloudg"]
CMD ["--help"]
