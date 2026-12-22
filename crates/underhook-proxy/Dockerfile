# syntax=docker/dockerfile:1

# Stage 1: compile the standalone underhook-proxy binary from workspace sources.
FROM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/underhook-core ./crates/underhook-core
COPY crates/underhook-gateway ./crates/underhook-gateway
COPY crates/underhook-proxy ./crates/underhook-proxy
COPY crates/underhook-wasm/Cargo.toml ./crates/underhook-wasm/Cargo.toml
RUN mkdir -p crates/underhook-wasm/src && touch crates/underhook-wasm/src/lib.rs
RUN cargo build --release --locked -p underhook-proxy --bin underhook-proxy

# Stage 2: minimal distroless non-root runtime.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=builder /src/target/release/underhook-proxy /underhook-proxy
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/underhook-proxy"]
