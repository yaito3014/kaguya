FROM rust:slim@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS builder
# protobuf-compiler: build.rs codegen. build-essential: C toolchain for
# aws-lc (reqwest's TLS) and bundled SQLite (rusqlite). pkg-config +
# libssl-dev: link native-tls (reqwest -> the IdP's JWKS).
RUN apt-get update && apt-get install -y \
        protobuf-compiler build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --release

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
# ca-certificates: trust roots for the HTTPS fetch of the IdP's JWKS. libssl3:
# runtime for native-tls.
RUN apt-get update && apt-get install -y ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/kaguya-auth /usr/local/bin/kaguya-auth
EXPOSE 8080
ENTRYPOINT ["kaguya-auth"]
