# rnikto

A Rust engine for [Nikto](https://github.com/sullo/nikto)'s test database.

Nikto is a single-threaded Perl scanner. It is the de-facto default for quick
web-server checks, and it is slow: the default run against one host is ~6,700
`db_tests` entries plus plugin requests, fired one at a time over a fresh
connection each. On a LAN that is minutes; over the internet it is tens of
minutes per host.

`rnikto` keeps Nikto's databases and matching semantics (the `db_tests` DSL,
tuning categories, `@VARIABLE` expansion, `db_outdated` version comparison) and
executes the same request set concurrently on Tokio. It is a drop-in for the
common flags, including Nikto's single-dash spelling (`-Tuning`, `-id`,
`-mutate`).

## Verified gap

Before writing this I checked the obvious candidates for an existing Rust port:

| project | Rust port |
|---|---|
| exiftool | `exif-oxide`, `exiftool-rs` (×2) |
| ansible | `lorica-labs/volant` |
| capa | `Yeti-Sec/capa-rs` |
| sphinx | `salioglu/sphinx-ultra` |
| asciidoctor | `jaredh159/asciidork` |
| jekyll | `alexeygrigorev/rustkyll` |
| **nikto** | **none — 0 GitHub repos, 0 crates.io crates** |

## Benchmark

Target: local Python `ThreadingHTTPServer` serving 14 known files
(`/phpinfo.php`, `/.env`, `/server-status`, `/web.config`, `/crossdomain.xml`,
`/test.php`, …), same host, warm cache. Reproduce with
`./scripts/bench-compare.sh`.

| | Nikto 2.6.1 (Perl) | rnikto 0.3.0 |
|---|---|---|
| wall time | **333 s** | **7.8 s** |
| requests | 7,970 | 7,053 |
| findings | 17 | 17 |
| max RSS | 66 MB | 77 MB |

**~43× faster**, identical console finding set (`id`, URI, message and advisory
link) — verified by diffing normalised output, not by eyeballing.

Nikto's extra requests are its plugin-only probes that are not ported (see
`docs/COVERAGE.md`); the `db_tests` set that produces the findings is the same.

A second target answers `200` to every path (soft-404) to exercise false
positive suppression. With `-Tuning 23`: 24 findings from Nikto, 24 from
rnikto.

## What is ported

- [x] `db_tests` loader with Nikto's backslash-escaped CSV parser
- [x] DSL matcher: `CODE:`, `BODY:`, `HEADER:`, `COOKIE:`, `!` negation,
      `&&`, `||`, parenthesised groups, `(?i)` inline flags
- [x] `@VARIABLE` expansion (`@CGIDIRS`, `@PHPINFODIRS`, `@JUNK(n)`, `@IP`,
      `@HOSTNAME`, …) with the same cartesian behaviour as `change_variables()`
- [x] Tuning categories, including `x` reverse tuning
- [x] CGI-directory discovery — skips ~11k pointless CGI probes when no CGI
      directory exists, exactly like Nikto
- [x] `db_headers_suggested` → 013587
- [x] `@INTERESTING_HEADERS` fingerprint headers → 000287
- [x] `db_outdated` version comparison (`vereval`) → 600xxx
- [x] `db_server_msgs` banner advisories → 800xxx
- [x] Dynamic (soft) 404 suppression for code-only tests, including Nikto's
      `dsl_requires_body_match()` exemption for positive BODY terms
- [x] `put_del_test` → 999994 / 999995
- [x] `ssl` — certificate, protocol, cipher, wildcard and hostname checks
- [x] `auth` — HTTP basic and digest guessing against `db_realms`
- [x] `springboot`, `sitefiles`, `optionsbleed`, `ms10_070`, `siebel`,
      `negotiate`, `apacheusers`, the edge header checks and the special
      banner paths
- [x] `-mutate` modes 1–6 with `-mutate-options`
- [x] `-evasion` modes 1–5, 7, 8
- [x] Plugin selection (`--Plugins "springboot,-auth"`)
- [x] Reporters: text, JSON, CSV, XML, HTML, SARIF
- [x] `--test-id` filter, custom UA, cookies, extra headers, proxy, TLS,
      timeouts, `--maxtime`, `--Pause`, `--progress`

Not ported, and why: see `docs/COVERAGE.md`. The short version is NTLM brute
force, raw TLS record probes (Heartbleed/POODLE, TLS 1.0/1.1) and the SQL
reporters.

## Build

```sh
cargo build --release
./target/release/rnikto -H
```

Requires a Nikto checkout for the data files:

```sh
git clone --depth 1 https://github.com/sullo/nikto /tmp/nikto
./target/release/rnikto -h example.com --db /tmp/nikto/program/databases
```

`--db` can be omitted if the databases are found in `./data`,
`../nikto/program/databases`, `./nikto/program/databases`,
`~/.local/share/rnikto/nikto/program/databases`, `~/.local/share/nikto`,
`/usr/share/nikto/databases`, `/usr/lib/nikto/databases` or
`/opt/nikto/program/databases`.

## Usage

```
rnikto -h <host> [options]

  -h, --host <host>        target host or IP
  -p, --port <port>        target port (default 80 / 443 with --ssl)
      --ssl                force TLS
  -o, --output <file>      write report to file
      --append             append to the report file
  -F, --Format <fmt>       text | json | csv | xml | html | sarif
      --Tuning <str>       Nikto tuning string (default: all tests)
      --test-id <a,b,c>    run only these Nikto test IDs
  -i, --id <user:pass>     credentials for the auth plugin
  -m, --mutate <modes>     mutation modes 1-6, or "all"
      --mutate-options <s> extra mutation dictionaries
  -e, --evasion <modes>    IDS evasion modes (1,2,3,4,5,7,8)
      --Plugins <list>     enable/disable plugins, e.g. "springboot,-auth"
      --timeout <secs>     per-request timeout (default 10)
      --concurrency <n>    parallel requests (default 100)
      --useragent <ua>     override User-Agent
      --vhost <host>       Host header override
  -C, --cgidirs <val>      CGI dirs: all | none | "/cgi-bin/ ..."
      --cookies <str>      Cookie header value
      --add-header <h>     extra request header, repeatable
      --useproxy <url>     send requests through a proxy
      --maxtime <secs>     stop the scan after this long
      --Pause <secs>       minimum gap between request starts
      --progress           live request counter on stderr
      --Single <uri>       scan only this URI
      --list-plugins       list plugin names and exit
      --list-tests         list test IDs from the database and exit
      --completions <sh>   print shell completions and exit
      --db <dir>           Nikto databases directory
      --followredirects    follow redirects
      --version            print version
  -H, --help               this help
```

## Design

```
src/db.rs        CSV + database loaders (db_tests, db_variables, db_outdated, …)
src/dsl.rs       Perl-compatible recursive-descent matcher
src/expand.rs    @VARIABLE cartesian expansion
src/http.rs      reqwest client, evasion transforms, proxy, cookies
src/checks.rs    response checks, robots/options/favicon/index/shellshock
src/plugins.rs   banner/version/header checks
src/plugin.rs    shared plugin context and -Plugins selection
src/scan.rs      tuning filter, CGI discovery, concurrent execution, maxtime
src/ssl.rs       TLS handshake and certificate reporting
src/auth.rs      basic/digest auth checks
src/extra.rs     springboot, sitefiles, siebel, negotiate, apacheusers, …
src/mutations.rs -mutate dictionaries
src/report.rs    text / JSON / CSV / XML / HTML
```

Everything in a request is derived from Nikto's own databases, so adding
coverage is a matter of implementing a plugin, not reimplementing the checks.

## Testing

```sh
cargo test                 # unit + CLI integration tests
./scripts/bench-compare.sh # finding parity against Perl Nikto
```

See `docs/TESTING.md` and `docs/ARCHITECTURE.md`.

## Licensing

`rnikto` is GPL-3.0-only, matching Nikto. Nikto's `databases/` directory is not
vendored here — the tool reads it from a Nikto checkout you provide.
