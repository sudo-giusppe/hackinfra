FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/hackinfra /usr/local/bin/hackinfra
ENV BIND=0.0.0.0:8080
EXPOSE 8080
CMD ["hackinfra", "serve"]
