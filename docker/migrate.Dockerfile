# syntax=docker/dockerfile:1
#
# Aplica migrations/ con sqlx-cli (mismo formato y tabla _sqlx_migrations que
# usará el backend si embebe las migraciones con sqlx::migrate!).
# Necesita DATABASE_URL. Contexto de build: la raíz del repo.
#
#   docker build -f docker/migrate.Dockerfile -t hackinfra-migrate .
#   docker run --rm -e DATABASE_URL=postgres://... hackinfra-migrate

ARG RUST_VERSION=1
ARG DEBIAN=bookworm

FROM rust:${RUST_VERSION}-${DEBIAN} AS sqlx
ARG SQLX_VERSION=0.8.6
RUN cargo install sqlx-cli --version "${SQLX_VERSION}" --locked \
      --no-default-features --features rustls,postgres

FROM debian:${DEBIAN}-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=sqlx /usr/local/cargo/bin/sqlx /usr/local/bin/sqlx
COPY migrations /migrations
ENTRYPOINT ["sqlx", "migrate"]
CMD ["run", "--source", "/migrations"]
