# syntax=docker/dockerfile:1
#
# Runner de hackinfra (orquestador de microVMs Firecracker).
#
# Solo funciona en un host Linux x86_64 con /dev/kvm: Firecracker y el kernel
# del invitado que bajan los scripts son x86_64. No corre en Railway (no hay KVM)
# ni en Docker Desktop de macOS; ahí la imagen compila pero `serve` no arranca VMs.
#
#   docker build --platform linux/amd64 -t hackinfra-runner .
#   docker compose --profile runner up runner

ARG RUST_VERSION=1
ARG DEBIAN=bookworm

# --- 1. Binario Rust -----------------------------------------------------------
FROM rust:${RUST_VERSION}-${DEBIAN} AS builder
WORKDIR /src
# Capa de dependencias: se recompila solo si cambian Cargo.toml / Cargo.lock.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/deps/hackinfra* target/release/hackinfra*
COPY src ./src
# touch: COPY conserva mtimes antiguos y cargo daría por buena la compilación de prueba.
RUN touch src/main.rs && cargo build --release --locked && strip target/release/hackinfra

# --- 2. Artefactos de la microVM (Firecracker, kernel, rootfs) ------------------
# Usa los mismos scripts del repo: fetch-artifacts.sh y build-rootfs.sh.
FROM debian:${DEBIAN}-slim AS artifacts
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl gcc libc6-dev e2fsprogs \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY scripts/fetch-artifacts.sh scripts/build-rootfs.sh ./scripts/
COPY guest ./guest
RUN ./scripts/fetch-artifacts.sh && ./scripts/build-rootfs.sh

# --- 3. Imagen final -------------------------------------------------------------
FROM debian:${DEBIAN}-slim AS runtime
# ip/nsenter/unshare (red y namespaces por VM), nft (allowlist),
# mke2fs/debugfs (disco de evidencia), curl (healthcheck).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl e2fsprogs iproute2 nftables procps util-linux \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /src/target/release/hackinfra /usr/local/bin/hackinfra
COPY --from=artifacts /src/.artifacts/release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64 /app/.artifacts/firecracker
COPY --from=artifacts /src/.artifacts/vmlinux-6.1.188 /app/.artifacts/vmlinux
COPY --from=artifacts /src/.artifacts/rootfs.ext4 /src/.artifacts/rootfs.manifest.json /app/.artifacts/

ENV FC_BIN=/app/.artifacts/firecracker \
    FC_KERNEL=/app/.artifacts/vmlinux \
    FC_ROOTFS=/app/.artifacts/rootfs.ext4 \
    HACKINFRA_WORK=/var/lib/hackinfra/work \
    HACKINFRA_EVIDENCE=/var/lib/hackinfra/evidence \
    BIND=0.0.0.0:8080
RUN mkdir -p /var/lib/hackinfra/work /var/lib/hackinfra/evidence
VOLUME ["/var/lib/hackinfra"]

EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${BIND##*:}/v1/healthz" || exit 1

ENTRYPOINT ["hackinfra"]
CMD ["serve"]
