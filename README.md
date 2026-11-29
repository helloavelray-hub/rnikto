# rnikto

[![CI](https://github.com/helloavelray-hub/rnikto/actions/workflows/ci.yml/badge.svg)](https://github.com/helloavelray-hub/rnikto/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/helloavelray-hub/rnikto)](https://github.com/helloavelray-hub/rnikto/releases)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange)](https://www.rust-lang.org)

A concurrent Rust engine for [Nikto](https://github.com/sullo/nikto)'s test
database. Same checks, same IDs, same wording — at web-scan speed instead of
Perl speed.

Nikto is the de-facto quick web-server scanner, and it is slow: ~7,200 tests
plus plugin probes, fired one connection at a time. `rnikto` reads the same
`program/databases/` directory, evaluates the same `db_tests` DSL, and runs the
request set on Tokio. It is a drop-in for the common flags, including Nikto's
single-dash spelling (`-Tuning`, `-id`, `-mutate`).

```sh
git clone --depth 1 https://github.com/sullo/nikto /tmp/nikto
rnikto -h example.com --db /tmp/nikto/program/databases
```

- **7,224** `db_tests` rows evaluated, across 21 plugin modules
- **21× faster** than Nikto 2.6.1 at the default settings, **43×** at
  `--concurrency 100` (measured below)
- **17/17** and **34/34** finding parity on the two fixtures, **24/24** with
  `-Tuning 23`
- NTLMv2, digest, basic auth; TLS certificate reporting and legacy-protocol
  detection; JSON, CSV, XML, HTML, SARIF and SQL reports

## Why this exists

Before writing it, the obvious candidates for an existing Rust port were
checked on 2026-11-29:

| project | Rust port |
|---|---|
| exiftool | `exif-oxide`, `exiftool-rs` (×2) |
| ansible | `lorica-labs/volant` |
| capa | `Yeti-Sec/capa-rs` |
| sphinx | `salioglu/sphinx-ultra` |
| asciidoctor | `jaredh159/asciidork` |
| jekyll | `alexeygrigorev/rustkyll` |
| **nikto** | no engine port found |

That last row is deliberately specific: `crates.io` returns 404 for `nikto`,
`rnikto` and `nikto-rs`, and GitHub's `nikto language:Rust` search returns three
repositories — rnikto, plus two pentest platforms that *invoke* the Perl
scanner as an external tool rather than reimplementing it. If a port exists
that the search missed, open an issue and this row gets corrected.

## Benchmark

Measured on 2026-11-29, one machine, localhost, warm cache:

- CPU: Intel Core i7-7820HQ @ 2.90 GHz (8 threads), Linux Mint 22.1
- Nikto 2.6.1 (Perl 5, `XML::Writer` from CPAN), default settings
- rnikto 0.4.0 release build; default `--concurrency 25`, or 100 where noted
- Fixture: `bench/target.py`, 14 files that should be found

| | Nikto 2.6.1 | rnikto 0.4.0 (default) | rnikto 0.4.0 (`--concurrency 100`) |
|---|---|---|---|
| wall time | 334.10 s | **15.96 s** (median of 3) | **7.79 s** (median of 3) |
| requests | 7,970 | 7,053 | 7,053 |
| findings | 17 | 17 | 17 |
| peak RSS | 64.3 MiB | 73.4 MiB | 78.0 MiB |

Speed-up is 20.9× at the default and 42.9× at concurrency 100. The extra memory
over Nikto is the in-flight request set; `--concurrency 1` brings it close to
the Perl scanner's footprint at the cost of wall time.

Second fixture (`bench/target_full.py` — cookies, Alt-Svc, Clacks, TRACE,
robots, directory listing, shellshock, favicon):

| | Nikto 2.6.1 | rnikto 0.4.0 (default) |
|---|---|---|
| wall time | 334.33 s | 16.12 s |
| requests | 8,022 | 7,103 |
| findings | 34 | 34 |

Soft-404 fixture (`bench/target_soft.py`, everything answers 200) with
`-Tuning 23`: Nikto 96.70 s / 2,322 requests / 24 findings; rnikto 8.03 s /
2,037 requests / 24 findings.

Reproduce any row:

```sh
./scripts/bench-compare.sh
TARGET=bench/target_full.py ./scripts/bench-compare.sh
TARGET=bench/target_soft.py TUNING=23 ./scripts/bench-compare.sh
```

The script normalises both tools' console output to `id|uri|message`, sorts it,
and diffs. It prints wall time and request count for each side, so the table
above is a transcript of that script, not a marketing number. CI runs the same
comparison on every push.

## Parity

`bench/target.py` and `bench/target_full.py` produce **identical** normalised
finding sets. On the soft-404 fixture the sets match too, with two known
cosmetic differences: the random filename in the PUT/DELETE probe
(`nikto-test-*.html`) and which response first carries the uncommon header
reported by `999100`.

Parity means the console finding set — ID, URI, message and advisory link. The
reporters are rnikto's own layouts; see [Output formats](#output-formats).

## Coverage

| Area | Status |
|---|---|
| `db_tests` (7,224 rows), tuning, `@VARIABLE` expansion, soft-404 | full |
| headers, cookies, options, robots, favicon, multiple index, shellshock, PUT/DELETE | full |
| outdated banners (600xxx), server messages (800xxx), content search (7505xx) | full |
| TLS certificate / protocol / cipher / wildcard / mismatch | full (rustls 1.2–1.3) |
| Legacy TLS: 1.0, 1.1, SSLv3 acceptance, CBC/POODLE signal (999950–999952) | full |
| auth: basic, digest, NTLMv2 | full; NTLMv1/SPNEGO not implemented |
| springboot, sitefiles, optionsbleed, ms10_070, siebel, negotiate, apacheusers | full |
| `-mutate` 1–6, `-mutate-options`, `-evasion` 1–5/7/8, `--Plugins` | full |
| SQL reporter (`report_sqlg` shape) | full; database writer (`report_sqld`) not implemented |
| Heartbleed, BEAST, CCS injection, DROWN | not implemented |

Every row, ID and caveat is in [`docs/COVERAGE.md`](docs/COVERAGE.md).

## Usage

```
rnikto -h <host> [options]

  -h, --host <host>        target host or IP
  -p, --port <port>        target port (default 80 / 443 with --ssl)
      --ssl                force TLS
  -o, --output <file>      write report to file
      --append             append to the report file
  -F, --Format <fmt>       text | json | csv | xml | html | sarif | sql
      --Tuning <str>       Nikto tuning string (default: all tests)
      --test-id <a,b,c>    run only these Nikto test IDs
  -i, --id <user:pass>     credentials for the auth plugin
  -m, --mutate <modes>     mutation modes 1-6, or "all"
      --mutate-options <s> extra mutation dictionaries
  -e, --evasion <modes>    IDS evasion modes (1-5,7,8; R = random UA)
      --Plugins <list>     enable/disable plugins, e.g. "springboot,-auth"
      --timeout <secs>     per-request timeout (default 10)
      --concurrency <n>    parallel requests (default 25)
      --rate <n>           requests/second ceiling
      --Pause <secs>       minimum gap between request starts
      --retries <n>        retry transport errors (default 0)
      --useragent <ua>     override User-Agent
      --vhost <host>       Host header override
  -C, --cgidirs <val>      CGI dirs: all | none | "/cgi-bin/ ..."
      --cookies <str>      Cookie header value
      --cookie-jar         persist cookies across requests
      --add-header <h>     extra request header, repeatable
      --useproxy <url>     send requests through a proxy
      --root <path>        prefix every request path
      --Single <uri>       scan only this URI
      --maxtime <secs>     stop the scan after this long
      --progress           live request counter on stderr
      --Display <flags>    V verbose, 1 redirects, 2 cookies, 3 200s, 4 URLs
      --db <dir>           Nikto databases directory
      --followredirects    follow redirects
      --fail-on-findings   exit 2 when findings are reported
      --dbcheck            validate the databases and exit
      --list-plugins       list plugin names and exit
      --list-tests         list test IDs from the database and exit
      --completions <sh>   print shell completions and exit
      --version            print version
  -H, --help               this help
```

Examples:

```sh
# quick scan against a local service
rnikto -h 127.0.0.1 -p 8080 --db /tmp/nikto/program/databases

# only the config-file and backup checks, 50 in flight, 2 s timeout
rnikto -h app.example.com --Tuning 123b --concurrency 50 --timeout 2 \
       --db /tmp/nikto/program/databases

# authenticated scan, session cookies kept
rnikto -h app.example.com -i admin:secret --cookie-jar \
       --db /tmp/nikto/program/databases

# TLS + JSON report + a 5 minute ceiling
rnikto -h example.com --ssl -F json -o report.json --maxtime 300 \
       --db /tmp/nikto/program/databases

# CI gate: SARIF for code scanning, non-zero exit on findings
rnikto -h staging.internal --ssl -F sarif -o rnikto.sarif --fail-on-findings
```

## Output formats

| Format | Shape |
|---|---|
| `text` | Nikto-style console report |
| `json` | one object, `schema_version: "1"`, stable field names |
| `csv` | header + one row per finding, Nikto quoting rules |
| `xml` | `niktoscans`/`niktoscan`/`scandetails`/`item` |
| `html` | self-contained page |
| `sarif` | SARIF 2.1.0 for GitHub code scanning / Azure DevOps |
| `sql` | `insert into nikto_table (...)` statements, `report_sqlg` shape |

The console finding set is identical across formats. The layouts are rnikto's
own and are not byte-identical to Nikto's reporters; JSON and SARIF are the
stable machine interfaces.

## Install

Prebuilt Linux x86_64 binary: [releases](https://github.com/helloavelray-hub/rnikto/releases).
The tag workflow in `.github/workflows/release.yml` also defines musl, macOS
(arm64/x86_64) and Windows builds; artifacts appear on the release page for the
tag that produced them.

From source:

```sh
cargo build --release
install -m755 target/release/rnikto ~/.local/bin/rnikto
```

Docker:

```sh
docker build -t rnikto .
git clone --depth 1 https://github.com/sullo/nikto /tmp/nikto
docker run --rm -v /tmp/nikto/program/databases:/nikto/program/databases \
  rnikto -h host.docker.internal -p 8080 --db /nikto/program/databases
```

A man page lives at `packaging/rnikto.1`; `packaging/build-deb.sh` builds a
local `.deb` (nothing is published).

`--db` can be omitted when the databases sit in `./data`,
`../nikto/program/databases`, `./nikto/program/databases`,
`~/.local/share/rnikto/nikto/program/databases`, `~/.local/share/nikto`,
`/usr/share/nikto/databases`, `/usr/lib/nikto/databases` or
`/opt/nikto/program/databases`.

## Limitations

Honest list, all documented in [`docs/COVERAGE.md`](docs/COVERAGE.md):

- **NTLMv1, SPNEGO/Kerberos, MIC and channel binding** are not implemented.
  NTLMv2 works against current IIS/Exchange defaults.
- **Heartbleed, BEAST, CCS injection and DROWN** need a completed handshake and
  key material; rnikto stops after ServerHello. Protocol downgrade (TLS
  1.0/1.1/SSLv3) and CBC-suite detection are implemented.
- **`-evasion` modes 6, A, B** change raw request-line separators; they are
  accepted and ignored.
- **`report_sqld`** (database writer) is not implemented; `-F sql` emits the
  generic INSERT format.
- A few header edge cases are transport-limited: `0x1f` header values are
  dropped by the HTTP stack, a literal trailing backslash is sent as `%5C`.
- rnikto is faster *per host*; it is not stealthier, and 25 in-flight requests
  still trip rate limits and IDS faster than Nikto's serial loop. Use `--rate`,
  `--Pause` and `--concurrency` when that matters.

## Design

```
src/db.rs        CSV + database loaders (db_tests, db_variables, db_outdated, …)
src/dsl.rs       Perl-compatible recursive-descent matcher
src/expand.rs    @VARIABLE cartesian expansion
src/http.rs      reqwest client, cookies, retries, rate limit, evasion, proxy
src/checks.rs    response checks, robots/options/favicon/index/shellshock
src/plugins.rs   banner/version/header checks
src/plugin.rs    shared plugin context and --Plugins selection
src/scan.rs      tuning filter, CGI discovery, concurrent execution, maxtime
src/ssl.rs       TLS handshake, certificate reporting, legacy protocol probes
src/auth.rs      basic, digest and NTLMv2 checks
src/extra.rs     springboot, sitefiles, siebel, negotiate, apacheusers, …
src/mutations.rs -mutate dictionaries
src/report.rs    text / JSON / CSV / XML / HTML / SARIF / SQL
```

Requests are derived from Nikto's databases, so adding coverage is a matter of
implementing a plugin, not reimplementing the checks. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Testing

```sh
cargo test                     # 128 unit + 12 CLI + 5 end-to-end tests
./scripts/bench-compare.sh     # full finding parity against Perl Nikto
```

The end-to-end suite starts real fixture servers (TLS, basic, digest, Spring
Boot, cookies) from `tests/fixtures/`; it skips cleanly when `python3` or
loopback listeners are unavailable. CI runs formatting, clippy with
`-D warnings`, the full suite, a release build, a smoke scan, the Nikto parity
comparison, `cargo audit`, and a Docker build. See
[`docs/TESTING.md`](docs/TESTING.md).

## Contributing

Compatibility first: every check must trace back to a Nikto plugin with the same
ID and wording, and every README number must be reproducible. See
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

GPL-3.0-only, matching Nikto. Nikto's `databases/` directory is not vendored —
point `--db` at a checkout you provide.
