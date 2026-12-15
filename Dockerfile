# syntax=docker/dockerfile:1.7
# Monica Cloud: one image with two server binaries (SQLite and PostgreSQL) and the built WebUI,
# following vaultwarden's single-container layout. Data lives in /data.
#
# The runtime stage runs as the unprivileged user `monica` (uid 10001).
# Bind mounts must be writable by that uid; named volumes get the right
# ownership automatically.

ARG NODE_VERSION=24
ARG RUST_VERSION=1
ARG DEBIAN_VERSION=bookworm

FROM node:${NODE_VERSION}-${DEBIAN_VERSION}-slim AS webui
WORKDIR /src/webui
COPY webui/package.json webui/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY webui/ ./
RUN npm run build

FROM rust:${RUST_VERSION}-${DEBIAN_VERSION} AS server
# libpq headers for the PostgreSQL build.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/server
COPY server/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=server-target-sqlite,target=/src/server/target \
    cargo build --manifest-path /src/server/Cargo.toml --release --locked \
    && cp /src/server/target/release/monica-cloud /usr/local/bin/monica-cloud-sqlite
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=server-target-postgres,target=/src/server/target \
    cargo build --manifest-path /src/server/Cargo.toml --release --locked --no-default-features --features postgres \
    && cp /src/server/target/release/monica-cloud /usr/local/bin/monica-cloud-postgres

FROM debian:${DEBIAN_VERSION}-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libpq5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 monica \
    && useradd --system --uid 10001 --gid monica --home-dir /data --no-create-home --shell /usr/sbin/nologin monica
WORKDIR /app
COPY --from=server /usr/local/bin/monica-cloud-sqlite /usr/local/bin/monica-cloud-postgres /app/
COPY docker/entrypoint.sh /app/entrypoint.sh
COPY --from=webui /src/webui/dist /app/web-vault
RUN mkdir -p /data && chown monica:monica /data /app/web-vault
USER monica
ENV DATA_FOLDER=/data \
    WEB_VAULT_FOLDER=/app/web-vault \
    ADDRESS=0.0.0.0 \
    PORT=8000
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=60s --timeout=10s --start-period=10s CMD-SHELL curl -fsS "http://127.0.0.1:${PORT}/alive" || exit 1
LABEL org.opencontainers.image.title="Monica Cloud" \
    org.opencontainers.image.description="Zero-knowledge sync server and web vault for Monica Pass (SQLite and PostgreSQL builds)" \
    org.opencontainers.image.source="https://github.com/Monica-Pass/Monica-Cloud" \
    org.opencontainers.image.licenses="AGPL-3.0-only"
ENTRYPOINT ["/app/entrypoint.sh"]
