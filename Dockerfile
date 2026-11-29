# syntax=docker/dockerfile:1.7
#
# rnikto runtime image.
#
# rnikto ships no database files: `--db` must point at a Nikto checkout's
# `program/databases` directory. Mount the checkout or just the databases
# read-only, e.g.
#
#   docker build -t rnikto .
#   docker run --rm -v /path/to/nikto/program/databases:/nikto/databases:ro \
#       rnikto -h example.com --db /nikto/databases
#
# or, from a full checkout:
#
#   docker run --rm -v /path/to/nikto:/nikto:ro \
#       rnikto -h example.com --db /nikto/program/databases
#
# `rnikto --version` and `-H` do not touch the databases, so they work with no
# mount at all. Reports written with `-o` need a writable mount, e.g.
# `-v "$PWD/reports:/reports" ... -o /reports/report.json`.
#
# Image size is dominated by the Debian base and CA certificates; the Rust
# toolchain never reaches the runtime stage.

# ---- build -----------------------------------------------------------------
FROM rust:1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./

# Compile third-party crates once against a stub binary so repeated source
# edits do not invalidate the dependency layer. `--locked` makes a stale
# Cargo.lock a build failure instead of a silent dependency update.
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs \
    && cargo build --release --locked

# ---- runtime ---------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="rnikto" \
      org.opencontainers.image.description="Fast Nikto-compatible web server scanner" \
      org.opencontainers.image.source="https://github.com/helloavelray-hub/rnikto" \
      org.opencontainers.image.licenses="GPL-3.0-only"

# rustls is used for TLS, so there is no OpenSSL runtime dependency. Root
# certificates are still needed when scanning public HTTPS endpoints.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home rnikto

COPY --from=builder /build/target/release/rnikto /usr/local/bin/rnikto

# Unprivileged by default; reports must be written to a mounted, writable path.
USER rnikto
WORKDIR /home/rnikto

ENTRYPOINT ["rnikto"]
