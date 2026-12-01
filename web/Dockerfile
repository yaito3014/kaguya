FROM rust:slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder
# protobuf-compiler: build.rs gRPC codegen. build-essential + pkg-config +
# libssl-dev: link native-tls (reqwest -> the OIDC provider over HTTPS).
RUN apt-get update && apt-get install -y \
        protobuf-compiler build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --release

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/kaguya-web /usr/local/bin/kaguya-web
COPY static /app/static
ENV KAGUYA_WEB_STATIC_DIR=/app/static
EXPOSE 8090
ENTRYPOINT ["kaguya-web"]
