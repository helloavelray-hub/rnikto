#!/usr/bin/env bash
# Reproducible finding-parity benchmark: Perl Nikto vs rnikto.
#
# Both scanners run against bench/target.py on a free local port. Their console
# output is normalised to `id|uri|message` lines, sorted, and diffed. Wall time
# and request counts are printed for each tool.
#
#   ./scripts/bench-compare.sh
#   NIKTO_DIR=/tmp/nikto TUNING=123 ./scripts/bench-compare.sh
#   STRICT=1 ./scripts/bench-compare.sh     # non-zero exit on any difference
#
# Environment:
#   NIKTO_DIR      Nikto checkout (default /home/adam/tools/nikto)
#   NIKTO_PL       nikto.pl path (default $NIKTO_DIR/program/nikto.pl)
#   DB             databases dir (default $NIKTO_DIR/program/databases)
#   BIN            rnikto binary (default <repo>/target/release/rnikto)
#   TARGET         fixture server (default <repo>/bench/target.py)
#   PORT           listen port (default: a free ephemeral port)
#   LATENCY        per-request fixture latency in seconds (default 0)
#   TUNING         Nikto tuning string passed to both tools (default: all)
#   NIKTO_TIMEOUT  wall-clock cap for the Perl scan (default 900 seconds)
#   STRICT         1 = exit non-zero when the finding sets differ
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NIKTO_DIR="${NIKTO_DIR:-/home/adam/tools/nikto}"
NIKTO_PL="${NIKTO_PL:-$NIKTO_DIR/program/nikto.pl}"
DB="${DB:-$NIKTO_DIR/program/databases}"
BIN="${BIN:-$ROOT/target/release/rnikto}"
TARGET="${TARGET:-$ROOT/bench/target.py}"
PORT="${PORT:-}"
LATENCY="${LATENCY:-0}"
TUNING="${TUNING:-}"
NIKTO_TIMEOUT="${NIKTO_TIMEOUT:-900}"
STRICT="${STRICT:-0}"

die() {
    echo "error: $*" >&2
    exit 1
}

command -v python3 >/dev/null 2>&1 || die "python3 is required"
[[ -f "$BIN" ]] || die "missing $BIN; run 'cargo build --release' or set BIN"
[[ -f "$TARGET" ]] || die "missing fixture $TARGET"
[[ -f "$NIKTO_PL" ]] || die "missing $NIKTO_PL; set NIKTO_DIR"
[[ -d "$DB" ]] || die "missing Nikto databases $DB"

# Recent Nikto versions load XML::Writer unconditionally. Prefer an existing
# per-user install before failing with an actionable message.
if ! perl -MXML::Writer -e1 >/dev/null 2>&1 && [[ -f "$HOME/perl5/XML/Writer.pm" ]]; then
    export PERL5LIB="$HOME/perl5${PERL5LIB:+:$PERL5LIB}"
fi
if ! perl -MXML::Writer -e1 >/dev/null 2>&1; then
    die "Perl module XML::Writer is missing; install libxml-writer-perl or set PERL5LIB"
fi

if [[ -z "$PORT" ]]; then
    PORT="$(
        python3 - <<'PY'
import socket

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
    )"
fi

TMP="$(mktemp -d)"
SRV=""
cleanup() {
    if [[ -n "$SRV" ]]; then
        kill "$SRV" 2>/dev/null || true
        wait "$SRV" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

tuning_args=()
if [[ -n "$TUNING" ]]; then
    tuning_args=(--Tuning "$TUNING")
fi
nikto_tuning_args=()
if [[ -n "$TUNING" ]]; then
    nikto_tuning_args=(-Tuning "$TUNING")
fi

elapsed() {
    awk -v start="$1" -v end="$2" 'BEGIN { printf "%.2f", (end - start) / 1000000000 }'
}

requests_from() {
    grep -oE '[0-9]+ requests' "$1" 2>/dev/null | head -n 1 | cut -d' ' -f1 || true
}

python3 "$TARGET" "$PORT" "$LATENCY" >"$TMP/target.log" 2>&1 &
SRV=$!

ready=0
for _ in $(seq 1 100); do
    if python3 -c \
        'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2).close()' \
        "$PORT" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "$ready" -eq 1 ]] || die "fixture server did not start on port $PORT"

echo "target: http://127.0.0.1:$PORT (latency ${LATENCY}s, tuning ${TUNING:-all})"

# ---- rnikto ----------------------------------------------------------------
start="$(date +%s%N)"
set +e
"$BIN" -h 127.0.0.1 -p "$PORT" --db "$DB" -o "$TMP/rnikto.txt" \
    "${tuning_args[@]}" >"$TMP/rnikto.stdout" 2>"$TMP/rnikto.stderr"
rnikto_rc=$?
set -e
end="$(date +%s%N)"
rnikto_wall="$(elapsed "$start" "$end")"
if [[ "$rnikto_rc" -ne 0 ]]; then
    echo "rnikto failed with exit code $rnikto_rc:" >&2
    cat "$TMP/rnikto.stderr" >&2
    exit "$rnikto_rc"
fi
rnikto_requests="$(requests_from "$TMP/rnikto.stdout")"

# ---- Perl Nikto ------------------------------------------------------------
timeout_args=()
if command -v timeout >/dev/null 2>&1; then
    timeout_args=(timeout "$NIKTO_TIMEOUT")
fi

start="$(date +%s%N)"
set +e
(
    cd "$NIKTO_DIR/program" || exit 1
    "${timeout_args[@]}" perl "$NIKTO_PL" \
        -h "http://127.0.0.1:$PORT" \
        -nointeractive -ask no \
        "${nikto_tuning_args[@]}"
) >"$TMP/nikto.txt" 2>&1
nikto_rc=$?
set -e
end="$(date +%s%N)"
nikto_wall="$(elapsed "$start" "$end")"
if [[ "$nikto_rc" -ne 0 ]]; then
    echo "Perl Nikto failed with exit code $nikto_rc:" >&2
    tail -n 40 "$TMP/nikto.txt" >&2
    exit "$nikto_rc"
fi
nikto_requests="$(requests_from "$TMP/nikto.txt")"

# ---- normalise -------------------------------------------------------------
# Both tools print findings as "+ [id] <uri>: <message>" (banner-only findings
# omit the "<uri>: " prefix). The URI is split back out so the comparison is on
# `id|uri|message` rather than report layout. Advisory "See: ..." links stay in
# the message: they are part of what the console reports.
cat >"$TMP/normalize.py" <<'PY'
import re
import sys

path = sys.argv[1]
rows = set()
finding = re.compile(r"^\+ \[(\d{6})\] (.*)$")
with_prefix = re.compile(r"^(/\S*?):\s+(.*)$")

with open(path, encoding="utf-8", errors="replace") as handle:
    for raw in handle:
        match = finding.match(raw.rstrip("\r\n"))
        if not match:
            continue
        ident, rest = match.group(1), match.group(2)
        prefix = with_prefix.match(rest)
        if prefix:
            uri, message = prefix.group(1), prefix.group(2)
        else:
            uri, message = "/", rest
        message = re.sub(r"\s+", " ", message).strip()
        rows.add(f"{ident}|{uri}|{message}")

for line in sorted(rows):
    print(line)
PY

python3 "$TMP/normalize.py" "$TMP/nikto.txt" | sort -u >"$TMP/nikto.norm"
python3 "$TMP/normalize.py" "$TMP/rnikto.txt" | sort -u >"$TMP/rnikto.norm"

nikto_items="$(wc -l <"$TMP/nikto.norm" | tr -d ' ')"
rnikto_items="$(wc -l <"$TMP/rnikto.norm" | tr -d ' ')"

# ---- report ----------------------------------------------------------------
printf '\n%-8s %10s %10s %10s\n' "tool" "wall (s)" "requests" "findings"
printf '%-8s %10s %10s %10s\n' \
    "nikto" "$nikto_wall" "${nikto_requests:-n/a}" "$nikto_items"
printf '%-8s %10s %10s %10s\n\n' \
    "rnikto" "$rnikto_wall" "${rnikto_requests:-n/a}" "$rnikto_items"

only_nikto="$(comm -23 "$TMP/nikto.norm" "$TMP/rnikto.norm" | wc -l | tr -d ' ')"
only_rnikto="$(comm -13 "$TMP/nikto.norm" "$TMP/rnikto.norm" | wc -l | tr -d ' ')"

parity=0
if diff -u "$TMP/nikto.norm" "$TMP/rnikto.norm" >"$TMP/findings.diff"; then
    echo "findings: identical (id|uri|message, sorted)"
else
    parity=1
    echo "findings: differ - $only_nikto only in Nikto, $only_rnikto only in rnikto"
    echo "('- ' = Nikto only, '+ ' = rnikto only)"
    cat "$TMP/findings.diff"
fi

if [[ "$STRICT" == "1" && "$parity" -ne 0 ]]; then
    exit 1
fi
