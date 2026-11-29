# syntax=docker/dockerfile:1.7
#
# rnikto runtime image.
#
# The scanner has no bundled test data: `--db` must point at a Nikto checkout's
# databases directory. Mount one into the container, e.g.
#
#   docker build -t rnikto .
#   docker run --rm -v /path/to/nikto:/nikto rnikto \
#       -h example.com --db /nikto/program/databases
#
# Image size is dominated by the Debian base and CA certificates; the Rust
# toolchain never reaches the runtime stage.

# ---- build -----------------------------------------------------------------
FROM rust:1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./

# Compile third-party crates once against a stub binary so repeated source
# edits do not invalidate the dependency layer.
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs \
    && cargo build --release --locked

# ---- runtime ---------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

# rustls is used for TLS, so there is no OpenSSL runtime dependency. Root
# certificates are still needed when scanning public HTTPS endpoints.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home rnikto

COPY --from=builder /build/target/release/rnikto /usr/local/bin/rnikto

USER rnikto
WORKDIR /home/rnikto

ENTRYPOINT ["rnikto"]
