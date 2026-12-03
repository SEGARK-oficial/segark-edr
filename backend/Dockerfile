# syntax=docker/dockerfile:1.7
# One image, two entrypoints: the agent-gateway and the management API (see deploy/docker-compose.yml).
FROM python:3.12.8-slim-bookworm@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0 AS build
RUN pip install --no-cache-dir uv==0.11.24
WORKDIR /app
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY openedr ./openedr
COPY migrations ./migrations
COPY datalake ./datalake
COPY alembic.ini ./
RUN uv sync --frozen --no-dev

FROM python:3.12.8-slim-bookworm@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0
RUN groupadd --system --gid 10001 openedr && useradd --system --uid 10001 --gid 10001 --home /app openedr \
 && install -d -m 0750 -o 10001 -g 10001 /data/packages \
 && install -d -m 0700 -o 10001 -g 10001 /data/collected
# ^ a new named volume mounted there (compose `packages`) starts with this owner: the API writes the
#   update packages and the agent releases into it as uid 10001 (it was root-owned, uploads failed).
COPY --from=build --chown=root:root /app /app
ENV PATH=/app/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "openedr.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--no-server-header"]
