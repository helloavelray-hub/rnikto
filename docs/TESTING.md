# Testing

Four layers: unit tests inside `src/`, a std-only CLI integration suite in
`tests/cli.rs`, plugin end-to-end tests in `tests/e2e.rs` that drive python3
fixtures, and benchmark/parity runs against a local Python HTTP server. Only
the benchmark layer needs a Nikto checkout; the e2e suite builds minimal
databases of its own.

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
cargo test                       # all test targets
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

## Plugin end-to-end tests

`tests/e2e.rs` runs the built binary against a python3 fixture server and
asserts on the finding IDs each plugin is supposed to produce. Like `cli.rs`,
it uses only `std` and `env!("CARGO_BIN_EXE_rnikto")`, so `cargo test` builds
the binary first. No network access beyond loopback and no Nikto checkout are
needed: `write_databases` creates `db_variables`, `db_useragents`,
`db_outdated`, `db_server_msgs`, and `db_tests` in a temporary directory, and
the optional databases are left out on purpose.

| Test | Fixture | Asserts |
|---|---|---|
| `ssl_plugin_reports_certificate_info_and_hostname_mismatch` | `tls_server.py` | `000137` certificate information, `999993` hostname mismatch, no expiry findings for the long-lived test certificate |
| `basic_auth_plugin_reports_realm_and_success` | `basic_auth_server.py` | no auth probes without `-i`; `700500` realm disclosure; success message only for the right credentials |
| `digest_auth_plugin_reports_realm_and_success` | `digest_auth_server.py` | `700500` digest realm; wrong credentials do not report success |
| `springboot_plugin_reports_actuator_findings` | `springboot_server.py` | `750001`–`750004` actuator discovery, health, version, and env findings |
| `cookie_checks_report_attributes_and_cookies_flag_unlocks_admin` | `cookie_server.py` | `000029` missing HttpOnly; a `--cookies` value lets a `995010` `CODE:200` test match a protected page |

The TLS fixture uses the checked-in self-signed pair
`tests/fixtures/tls_server.pem` and `tls_key.pem` (CN=localhost). Fixtures take
an ephemeral loopback port as their only argument and are killed when the
fixture guard is dropped, so a failed assertion cannot leave a listener behind.
The scans use `--Tuning x` and an explicit `--Plugins` list to keep unrelated
checks out of the output.

```sh
cargo test --release --test e2e
cargo test --test e2e -- --nocapture      # show fixture stderr
```

`spawn_fixture` returns `None` when `python3` is missing or a loopback
listener cannot be bound; the test then prints a skip message and returns
instead of failing. Everything else is asserted: if a fixture starts but does
not listen within ten seconds, or the expected finding ID is absent, the test
fails.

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

### `.github/workflows/ci.yml`

Runs on `ubuntu-latest` with stable Rust. A newer push to the same branch
cancels the previous run. Four jobs run in parallel:

| Job | What it does |
|---|---|
| `test` | `cargo fmt --all -- --check`; `cargo clippy --all-targets --locked -- -D warnings -A dead_code`; `cargo test --release --locked` (unit, `cli.rs`, `e2e.rs`); `cargo build --release --locked`; clones Nikto, starts `bench/target.py` on a free port, scans it with `--db`, and requires exit 0 plus at least one finding |
| `parity` | installs `libxml-writer-perl`, clones Nikto, builds, then runs `TARGET=bench/target.py STRICT=1 ./scripts/bench-compare.sh`. Any normalised finding difference fails the job; the job cap is 20 minutes |
| `audit` | installs `cargo-audit` if it is not in the cache, then runs `cargo audit` against the RustSec advisory database |
| `docker` | Buildx builds the `Dockerfile` without pushing, then runs `docker run --rm rnikto:ci --version` to prove the image starts |

The e2e suites assume the runner permits a loopback listener; if binding
fails, they print a skip message and return instead of failing. The `test`
and `parity` jobs assume the runner can reach GitHub to clone Nikto.

### `.github/workflows/release.yml`

Runs on `push` of a `v*` tag. It rejects a tag that does not match the
version in `Cargo.toml`, then builds a matrix: `x86_64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (via `cross`),
`aarch64-apple-darwin`, `x86_64-apple-darwin`, and `x86_64-pc-windows-msvc`.
Each job strips where applicable, packages the binary with `LICENSE` and
`README.md` as `.tar.gz` (or `.zip` on Windows), and uploads an artifact. A
final job writes `sha256sums.txt` and attaches everything to the GitHub
release.

These are build definitions, not published files: binaries for a target exist
only after the workflow has run successfully for a tag. The Linux GNU binary
is built on `ubuntu-22.04` to keep the glibc baseline lower than the runner
image's default.

### `.github/dependabot.yml`

Opens weekly pull requests for `cargo` and `github-actions` updates.

## Troubleshooting

- `+ ERROR: --db ... is not a directory` — pass the checkout's
  `program/databases`, not `program/`.
- `Nikto databases not found; pass --db ...` — the implicit search paths
  (`data`, `../nikto/program/databases`, `$HOME/tools/nikto/program/databases`,
  system directories) missed. The error lists every path that was tried.
- Formatting check fails — run `cargo fmt --all`; `src/` is owned by the engine
  work, so coordinate before reformatting it.
- Clippy dead-code warnings — plugin modules may be staged before the
  orchestrator calls them; CI allows `dead_code` only.
