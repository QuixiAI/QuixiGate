# Optional multi-stage Dockerfile for server / homelab / Kubernetes deployments.
# QuixiGate itself is a standalone single binary with zero Docker dependency.

FROM node:22-slim AS ui-builder
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY assets ./assets
COPY --from=ui-builder /src/ui/dist ./ui/dist
RUN cargo build --release --locked -p quixigate \
    && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/QuixiAI/QuixiGate" \
      org.opencontainers.image.description="Zero-allocation Rust AI gateway (OpenAI, Anthropic, Gemini, Codex, Ollama, OpenRouter)" \
      org.opencontainers.image.licenses="MIT"

COPY --from=rust-builder /src/target/release/quixigate /usr/local/bin/quixigate
COPY --from=rust-builder --chown=65532:65532 /data /data

ENV QUIXIGATE_DATA_DIR=/data \
    QUIXIGATE_HOST=0.0.0.0 \
    QUIXIGATE_PORT=4000 \
    QUIXIGATE_NO_BROWSER=1

VOLUME ["/data"]
EXPOSE 4000

ENTRYPOINT ["/usr/local/bin/quixigate"]
CMD ["serve"]
