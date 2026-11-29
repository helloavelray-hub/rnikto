# Testing

Three layers: unit tests inside `src/`, a std-only CLI integration suite in
`tests/cli.rs`, and fixture-based benchmark/parity runs against a local Python
HTTP server. Only the benchmark layer needs a Nikto checkout.

## Prerequisites

- Stable Rust with `rustfmt` and `clippy`
- Python 3 (fixture servers and the parity normaliser)
- Perl with `XML::Writer` (`libxml-writer-perl`) for the Perl Nikto runs
- A Nikto checkout for full scans, e.g. `/home/adam/tools/nikto` or
  `git clone --depth 1 https://github.com/sullo/nikto /tmp/nikto`

The database directory is always the checkout's `program/databases`.

## Unit tests

The unit tests live next to the code and cover the parsers and matchers:
`db` CSV/unescape rules, `dsl` expression parsing and evaluation, `expand`
variable cartesian product, `plugins` version comparison and header parsing,
`checks` cookie/header/content-search helpers, `http` path encoding, `auth`
digest construction, and the mutation/extra helpers.

```sh
cargo test --bin rnikto          # unit tests only
cargo test                       # unit + integration
```

## CLI integration tests

`tests/cli.rs` uses only `std` and `env!("CARGO_BIN_EXE_rnikto")`; there are no
dev-dependencies. Cargo builds the binary before running the suite.

```sh
cargo test --test cli
cargo test --test cli -- --nocapture      # show scanner stderr
```

| Test | What it asserts |
|---|---|
| `help_flag_prints_usage_and_exits_zero` | `-H` prints the usage block, exits 0, writes nothing to stderr |
| `version_flag_prints_version` | `--version` prints `rnikto <CARGO_PKG_VERSION>` |
| `missing_host_prints_usage` | no arguments prints usage instead of starting a scan |
| `db_path_that_is_not_a_directory_is_rejected` | `--db <regular-file>` exits non-zero with `--db ... not a directory` |
| `invalid_port_is_rejected` | `--port not-a-port` and `--port 70000` are clap usage errors (exit 2) |
| `test_id_requires_a_value` | `--test-id` without a value is a clap usage error |
| `scan_filters_test_ids_and_writes_report` | end-to-end scan against a std fixture: comma-separated `--test-id` values are parsed and filtered, text and JSON `-o` reports are written |

The end-to-end test builds a five-file fake database in a temporary directory
and starts a `TcpListener` on `127.0.0.1:0` that answers `200` for `/` and
`404` elsewhere (the 404 keeps the random soft-404 probe from suppressing
code-only matches). It does not touch the network beyond loopback and does not
need Nikto data. Any test that needs a real database is intentionally kept out
of this suite; use the smoke scan below instead.

Run the release profile when checking performance-sensitive changes:

```sh
CARGO_TARGET_DIR=/tmp/opencode/target-ci cargo test --release
```

## Fixture servers and manual scans

Three fixtures live in `bench/`:

| Fixture | Behaviour |
|---|---|
| `bench/target.py <port> [latency]` | 14 exposed files, Apache/PHP banners, no CGI directory |
| `bench/target_full.py <port>` | adds cookies, headers, OPTIONS/TRACE, robots, directory listing, favicon, shellshock surface |
| `bench/target_soft.py <port>` | answers `200` to every path to exercise soft-404 suppression |

Example:

```sh
python3 bench/target.py 8099 &
cargo run --release -- \
  -h 127.0.0.1 -p 8099 \
  --db /tmp/nikto/program/databases
```

Stop the server with `kill "$!"` (or `pkill -f bench/target.py`).

## Benchmark and parity scripts

### `bench/run.sh`

Repeated rnikto timing, optionally with a Perl Nikto comparison:

```sh
./bench/run.sh
NIKTO=/tmp/nikto/program/nikto.pl DB=/tmp/nikto/program/databases ./bench/run.sh
```

Environment: `PORT`, `LATENCY`, `REPS`, `DB`, `NIKTO`.

### `scripts/bench-compare.sh`

A single parity run of both tools against `bench/target.py`, with normalised
findings and wall times:

```sh
./scripts/bench-compare.sh
NIKTO_DIR=/tmp/nikto TUNING=123 ./scripts/bench-compare.sh
STRICT=1 ./scripts/bench-compare.sh
```

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `NIKTO_DIR` | `/home/adam/tools/nikto` | Nikto checkout |
| `NIKTO_PL` | `$NIKTO_DIR/program/nikto.pl` | Perl entry point |
| `DB` | `$NIKTO_DIR/program/databases` | database directory |
| `BIN` | `target/release/rnikto` | rnikto binary |
| `TARGET` | `bench/target.py` | fixture server |
| `PORT` | free ephemeral port | fixture port |
| `LATENCY` | `0` | per-request fixture delay |
| `TUNING` | all tests | same tuning string passed to both tools |
| `NIKTO_TIMEOUT` | `900` | wall-clock cap for the Perl run |
| `STRICT` | `0` | `1` exits non-zero when finding sets differ |

Both tools run in text mode and their console findings are captured to a file.
The normaliser matches the shared `+ [id] <uri>: <message>` line format, splits
the URI back out (banner-only findings with no URI prefix are attributed to
`/`), collapses whitespace, deduplicates, sorts, and emits `id|uri|message`.
The diff is therefore about finding content, not report layout. A default full
Perl run takes several minutes; set `TUNING` for a quick pass.

Recent Nikto versions load `XML::Writer` at startup even for text output. If it
is not installed system-wide, the script picks up a per-user
`$HOME/perl5/XML/Writer.pm`; otherwise install `libxml-writer-perl` or set
`PERL5LIB`.

## CI

`.github/workflows/ci.yml` runs on `ubuntu-latest` with stable Rust:

1. `cargo fmt --all -- --check`
2. `cargo clippy --all-targets -- -D warnings -A dead_code`
3. `cargo test --release`
4. `cargo build --release`
5. clones Nikto, starts `bench/target.py` on a free port, scans it with
   `--db`, and requires exit 0 plus at least one finding

The CLI suite assumes the runner permits a loopback listener; if binding fails,
the end-to-end test prints a skip message and returns instead of failing. The
smoke scan assumes the runner can reach GitHub to clone Nikto.

## Troubleshooting

- `+ ERROR: --db ... is not a directory` — pass the checkout's
  `program/databases`, not `program/`.
- `Nikto databases not found; pass --db ...` — the implicit search paths
  (`data`, `../nikto/program/databases`, `/usr/share/nikto/databases`,
  `/opt/nikto/program/databases`) missed.
- Formatting check fails — run `cargo fmt --all`; `src/` is owned by the engine
  work, so coordinate before reformatting it.
- Clippy dead-code warnings — plugin modules may be staged before the
  orchestrator calls them; CI allows `dead_code` only.
