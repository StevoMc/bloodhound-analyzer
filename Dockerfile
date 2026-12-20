# bhqc — BloodHound QuickWin analyzer
#
# Digest-pinned base. A tag is a mutable pointer: `python:3.12-slim` is a
# different image every few weeks, so a tag-only FROM means the image that ships
# a finding to a client is not the image anyone reviewed. The digest is the
# content address of the exact manifest, so `docker build` either reproduces
# that image or fails.
#
# Refresh it deliberately, never incidentally:
#     docker pull python:3.12-slim
#     docker image inspect python:3.12-slim --format '{{index .RepoDigests 0}}'
# and update the line below. Do that on a schedule: the base carries the
# OpenSSL/zlib/glibc CVEs this project does not itself patch, and a pin that is
# never refreshed is a pin to a known-vulnerable image.
# Resolved 2026-09-04 for python:3.12-slim (Debian trixie, Python 3.12.12).
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# ---- build ---------------------------------------------------------------
# uv is copied from its own digest-pinned image rather than curl|sh'd: an
# install script fetched at build time is an unpinned dependency in the middle
# of a pinned build.
COPY --from=ghcr.io/astral-sh/uv:0.11.15@sha256:e590846f4776907b254ac0f44b5b380347af5d90d668138ca7938d1b0c2f98d3 /uv /usr/local/bin/uv

WORKDIR /app

# The lock file first, so a source-only edit does not re-resolve the world.
COPY pyproject.toml uv.lock README.md ./
COPY queries ./queries
COPY utils ./utils
COPY api.py cli.py core.py main.py ./

# --locked fails the build on a drifted uv.lock instead of quietly regenerating
# it, so the image resolves exactly what was reviewed. --no-dev keeps pytest,
# mypy, ruff and xenon out of an image that only has to run.
ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/app/.venv
RUN uv sync --locked --no-dev --extra pdf

# ---- runtime -------------------------------------------------------------
# Non-root. The tool reads a database over Bolt and writes report files; nothing
# it does needs uid 0, and a container that runs as root turns any RCE in a
# dependency into root-in-the-container.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin bhqc \
    && mkdir -p /reports \
    && chown -R bhqc:bhqc /app /reports
USER bhqc

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Reports land here, so `-v $(pwd)/out:/reports` is the one mount an operator
# needs. Measured: a bind mount REPLACES this directory and keeps the HOST's
# ownership, so the chown above helps only an unmounted run -- writing into a
# mount owned by the invoking user needs `--user "$(id -u):$(id -g)"`, which
# the README spells out.
WORKDIR /reports

ENTRYPOINT ["bhqc"]
CMD ["--help"]
