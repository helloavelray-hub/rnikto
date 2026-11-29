#!/usr/bin/env bash
# Build a Debian package for rnikto from the local build tree.
#
#   ./packaging/build-deb.sh
#   SKIP_BUILD=1 ./packaging/build-deb.sh
#   BIN=/tmp/opencode/rnikto ARCH=amd64 ./packaging/build-deb.sh
#
# Output: dist/rnikto_<version>_<arch>.deb
#
# This is a local packaging helper. Nothing is signed, uploaded, or published;
# in particular, building this .deb does not place it in any apt repository.
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() {
    echo "error: $*" >&2
    exit 1
}

# Cargo.toml is the only version source; the release workflow enforces that the
# git tag matches it.
VERSION="${VERSION:-$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -n 1)}"
[[ -n "$VERSION" ]] || die "cannot read version from Cargo.toml"

ARCH="${ARCH:-$(dpkg --print-architecture)}"
BIN="${BIN:-$ROOT/target/release/rnikto}"
MAINTAINER="${MAINTAINER:-rnikto maintainers <helloavelray-hub@users.noreply.github.com>}"
OUT="${OUT:-$ROOT/dist/rnikto_${VERSION}_${ARCH}.deb}"
MANPAGE="$ROOT/packaging/rnikto.1"

command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is required (Debian/Ubuntu)"
[[ -f "$MANPAGE" ]] || die "missing $MANPAGE"

# Prefer cargo-deb only when the crate actually carries Debian metadata. With
# no [package.metadata.deb] section it has no asset list or maintainer and
# would need a Cargo.toml edit, so the hand-built tree below is used instead.
if command -v cargo-deb >/dev/null 2>&1 \
    && grep -q '^\[package\.metadata\.deb\]' Cargo.toml; then
    cargo deb
    deb="$(find target/debian -maxdepth 1 -name 'rnikto_*.deb' -printf '%T@ %p\n' \
        | sort -n | tail -n 1 | cut -d' ' -f2-)"
    [[ -n "$deb" ]] || die "cargo-deb produced no .deb"
    mkdir -p "$(dirname "$OUT")"
    cp "$deb" "$OUT"
    printf '\nbuilt %s (cargo-deb)\n' "$OUT"
    dpkg-deb --info "$OUT"
    exit 0
fi

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
    cargo build --release --locked || die "cargo build --release --locked failed"
fi
[[ -x "$BIN" ]] || die "missing $BIN; run 'cargo build --release --locked' or set BIN"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKGROOT="$STAGE/rnikto"

install -Dm755 "$BIN" "$PKGROOT/usr/bin/rnikto"
install -Dm644 "$MANPAGE" "$PKGROOT/usr/share/man/man1/rnikto.1"
gzip -9n "$PKGROOT/usr/share/man/man1/rnikto.1"

install -Dm644 "$ROOT/LICENSE" "$PKGROOT/usr/share/doc/rnikto/copyright"
install -Dm644 "$ROOT/README.md" "$PKGROOT/usr/share/doc/rnikto/README.md"
install -Dm644 "$ROOT/docs/COVERAGE.md" "$PKGROOT/usr/share/doc/rnikto/COVERAGE.md"
gzip -9n -c "$ROOT/CHANGELOG.md" >"$PKGROOT/usr/share/doc/rnikto/changelog.gz"

installed_kb="$(du -sk "$PKGROOT" | cut -f1)"

mkdir -p "$PKGROOT/DEBIAN"
cat >"$PKGROOT/DEBIAN/control" <<EOF
Package: rnikto
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: ${MAINTAINER}
Installed-Size: ${installed_kb}
Section: net
Priority: optional
Homepage: https://github.com/helloavelray-hub/rnikto
Description: fast Nikto-compatible web server scanner
 rnikto runs Nikto's test database on a concurrent Rust engine. It reads the
 same program/databases directory as Nikto and reports the same numeric test
 IDs and finding wording, issuing requests in parallel instead of one at a
 time.
 .
 The Nikto database files are not bundled. Install Nikto or point --db at a
 checkout's program/databases directory.
EOF

mkdir -p "$(dirname "$OUT")"
dpkg-deb --root-owner-group --build "$PKGROOT" "$OUT"

printf '\nbuilt %s\n' "$OUT"
dpkg-deb --info "$OUT"
