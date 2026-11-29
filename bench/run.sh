#!/usr/bin/env bash
# Compare Nikto and rnikto against the same local target.
#
#   ./bench/run.sh                 # rnikto only, 3 timed runs
#   NIKTO=/tmp/nikto/program/nikto.pl ./bench/run.sh   # full parity + timing
set -euo pipefail

PORT="${PORT:-8099}"
LATENCY="${LATENCY:-0}"
REPS="${REPS:-3}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="$ROOT/bench/target.py"
BIN="$ROOT/target/release/rnikto"
DB="${DB:-/tmp/nikto/program/databases}"
TMP="$(mktemp -d)"
trap 'kill "${SRV:-0}" 2>/dev/null || true; rm -rf "$TMP"' EXIT

python3 "$TARGET" "$PORT" "$LATENCY" &
SRV=$!
sleep 1

# ---- rnikto ---------------------------------------------------------------
best=99999
for i in $(seq 1 "$REPS"); do
  /usr/bin/time -f "%e %M" -o "$TMP/rnikto.$i.time" \
    "$BIN" -h 127.0.0.1 -p "$PORT" --db "$DB" > "$TMP/rnikto.$i.out" 2>/dev/null
  wall=$(cut -d' ' -f1 "$TMP/rnikto.$i.time")
  awk -v a="$wall" -v b="$best" 'BEGIN{exit !(a<b)}' && best=$wall
done
rss=$(cut -d' ' -f2 "$TMP/rnikto.$REPS.time")
reqs=$(grep -oE '[0-9]+ requests:' "$TMP/rnikto.$REPS.out" | grep -oE '^[0-9]+')
items=$(grep -cE '^\+ \[[0-9]+\]' "$TMP/rnikto.$REPS.out" || true)

echo "rnikto   wall=${best}s  rss=${rss}kB  requests=${reqs}  items=${items}"

# ---- nikto ----------------------------------------------------------------
if [[ -n "${NIKTO:-}" ]]; then
  start=$(date +%s.%N)
  perl "$NIKTO" -h "http://127.0.0.1:$PORT" -nointeractive -ask no \
    > "$TMP/nikto.out" 2>&1 || true
  end=$(date +%s.%N)
  nwall=$(awk -v a="$start" -v b="$end" 'BEGIN{printf "%.1f", b-a}')
  nitems=$(grep -cE '^\+ \[[0-9]+\]' "$TMP/nikto.out" || true)
  echo "nikto    wall=${nwall}s  items=${nitems}"

  grep -E '^\+ \[[0-9]+\]' "$TMP/nikto.out"  | sed 's/[[:space:]]*$//' | sort > "$TMP/norm.nikto"
  grep -E '^\+ \[[0-9]+\]' "$TMP/rnikto.$REPS.out" | sed 's/[[:space:]]*$//' | sort > "$TMP/norm.rnikto"
  if diff -u "$TMP/norm.nikto" "$TMP/norm.rnikto" > "$TMP/diff"; then
    echo "parity:  identical finding set"
  else
    echo "parity:  DIFFERENCES"
    cat "$TMP/diff"
  fi
fi
