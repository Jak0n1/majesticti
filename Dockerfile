# syntax=docker/dockerfile:1
# MajesticTI image (TZ NF-D-1, NF-S-8).
#
# Build:  docker build -t majesticti .
# If Docker Hub is unreachable, take the base image from a mirror:
#         docker build --build-arg PYTHON_IMAGE=mirror.gcr.io/library/python:3.12-slim-bookworm .

ARG PYTHON_IMAGE=python:3.12-slim-bookworm

# --- build: resolve dependencies exactly from uv.lock -----------------------------------
FROM ${PYTHON_IMAGE} AS build

ARG UV_VERSION=0.13.1
# uv comes from PyPI rather than ghcr.io: one registry less to reach.
RUN pip install --no-cache-dir "uv==${UV_VERSION}"

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv

WORKDIR /src
# Dependencies first: this layer is reused until uv.lock changes.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY majesticti ./majesticti
RUN uv sync --locked --no-dev --no-editable

# --- runtime: Python + the virtualenv, nothing else ---------------------------------------
FROM ${PYTHON_IMAGE}

LABEL org.opencontainers.image.title="MajesticTI" \
      org.opencontainers.image.description="Self-hosted single-pane IOC lookup portal" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd --system --gid 10001 mti \
    && useradd --system --uid 10001 --gid mti --home-dir /app --no-create-home mti \
    && mkdir -p /app/data \
    && chown mti:mti /app/data

COPY --from=build /app/.venv /app/.venv

ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MTI_HOST=0.0.0.0 \
    MTI_PORT=8000 \
    MTI_DATABASE_URL=sqlite+aiosqlite:////app/data/majesticti.db

WORKDIR /app
USER mti
VOLUME ["/app/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"]

CMD ["mti", "serve"]
