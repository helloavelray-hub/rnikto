# Architecture

`rnikto` is a single binary crate. `src/main.rs` declares every module, so
there is no library target and integration tests cannot import internals; they
drive the binary instead. The engine keeps Nikto's data files and matching
semantics, and replaces the sequential Perl request loop with Tokio.

## Module map

| Module | Responsibility |
|---|---|
| `main.rs` | Argument dispatch, help/version, database and target resolution, scan invocation, report rendering and output |
| `cli.rs` | Clap `Args` struct and the hand-written help text (`-H` is help, `-h` is host) |
| `db.rs` | `Databases::find_dir/load`, Nikto's fully-quoted CSV parser, C-style field unescaping, test/variable/banner structures |
| `dsl.rs` | Parser and evaluator for Nikto's `CODE:`, `BODY:`, `HEADER:`, `COOKIE:` matcher language, including negation, conjunction, disjunction, groups and inline `(?i)` |
| `expand.rs` | `@VARIABLE`, `@JUNK(n)` and cartesian URI expansion with Nikto's semantics |
| `scan.rs` | Orchestration: `Target`, `Options`, recon, soft-404 probe, CGI discovery, test compilation, job fan-out, per-response matching, plugin passes, dedupe |
| `http.rs` | Reqwest client (rustls, HTTP/1.1, no redirects by default), header/cookie normalisation, request counter, path encoding, evasion hook |
| `checks.rs` | Compiled per-response checks (`Checks::new/response_items`: cookies, content search, header checks, suggested headers) and the multi-request passes (`robots`, `options`, `multiple_index`, `favicon`, `shellshock`) |
| `plugins.rs` | Pure helpers for banner-derived findings: interesting headers, suggested headers, outdated-version comparison, server-message advisories |
| `model.rs` | `Response`, `Item`, `ScanReport`; console rendering, trailing-period rule, advisory-link expansion |
| `report.rs` | Text/JSON/CSV/XML/HTML renderers and the output-file writer |
| `plugin.rs` | `Ctx` shared by optional plugin modules: client, base headers, database, target, options, SSL flag, discovered CGI directories |
| `auth.rs` | HTTP Basic/Digest auth plugin (port of `nikto_auth`), built on `Ctx` |
| `ssl.rs` | TLS/certificate reporting plugin (port of `nikto_ssl`) |
| `mutations.rs` | `-mutate` dictionary mutations |
| `extra.rs` | Smaller Nikto plugins (springboot, sitefiles, optionsbleed, negotiate, header edge cases, ...) |

The binary has no bundled data. `Databases::find_dir` honours `--db`, then
falls back to `data`, `../nikto/program/databases`,
`/usr/share/nikto/databases`, and `/opt/nikto/program/databases`, looking for
`db_tests` in each candidate.

## End-to-end data flow

```
db_variables, db_useragents, db_outdated, db_server_msgs,
db_tests, db_content_search, db_favicon, ...
        |
        v
Databases::load  ──────────────►  compiled regexes / lookup tables
        |
CLI ──► Options, Target::resolve ──► scan::run
                                      |
  1. recon GET / ──► banner findings (000287, headers, outdated, msgs)
  2. random-path probe ──► soft-404 body, if the server answers 200
  3. CGI discovery (unless -C given) ──► narrowed @CGIDIRS
  4. filter db_tests by tuning + --test-id, parse DSL
  5. expand each test URI into concrete Jobs
  6. buffer_unordered(concurrency) ──► fetch ──► Checks::response_items
                                                + Dsl::evaluate
                                                + soft-404 suppression
  7. plugin passes: robots, options, multiple_index, favicon,
     shellshock, put/delete; optional ssl, auth, extra and mutation modules
  8. dedupe_semantic + exact (uri, message, method) dedupe + sort
                                      |
                                      v
                               ScanReport ──► report::render ──► stdout / -o
```

### Loading

`Databases::load` reads the required files (`db_variables`, `db_useragents`,
`db_outdated`, `db_server_msgs`, `db_tests`) and treats the newer optional
files as best-effort. `db_tests` rows become `Test { id, references, tuning,
uri, method, dsl, message, data, headers }`; duplicate IDs follow Nikto's
"last row wins" rule. URLs in test rows are still templates at this stage.

### Recon and probes

The root `GET /` must succeed; a failure aborts the scan with a "cannot reach"
error. Banner findings are derived from that response before any test jobs run.
A random path is fetched once to detect soft-404 servers: if it returns `200`,
the body is remembered and later used to suppress matches that only agree on a
status code.

CGI directories are narrowed by probing each `@CGIDIRS` entry and keeping those
that return `401`, `403`, `405`, or a directory listing; this is what lets
Nikto skip roughly 11k CGI requests on servers without CGI.

### Jobs and concurrency

Tests that pass the tuning and `--test-id` filters are DSL-parsed once and
stored in a `Vec<CompiledTest>`. `expand` turns each URI template into one or
more concrete URIs, producing a `Vec<Job>` with method, headers, and body.
Jobs are consumed by `stream::iter(...).buffer_unordered(concurrency)`, so at
most `concurrency` requests are in flight. Each task holds `Arc<HttpClient>`
and `Arc<Checks>`, clones the small per-job header list, and returns
`(failed, Vec<Item>)`. Network errors increment the error count; they do not
abort the scan.

`HttpClient` counts every `fetch` in an `AtomicUsize`, caps bodies at 2 MiB,
lower-cases and joins duplicate response headers, and parses `Set-Cookie` into
a header map plus a cookie map, mirroring Nikto's `rebuild_response`.

### Matching

For every response, `Checks::response_items` runs the post-fetch hooks that
Nikto applies to all traffic (cookie flags, content-search patterns, header
presence/leakage, suggested headers). The test's DSL is then evaluated against
the same `Response`. If it matches, the item message is rendered as
`"<uri>: <db message>"`.

Soft-404 suppression applies only when all three hold:

1. the response status is `200`,
2. the DSL does not require a positive body match
   (`Dsl::requires_body_match`), and
3. the body equals the random-path probe body.

That mirrors Nikto's `dsl_requires_body_match()` exemption for tests whose
finding depends on body content.

### Plugin passes

After the job stream drains, multi-request plugins run sequentially against the
same client: `robots`, `options`, `multiple_index`, `favicon`, `shellshock`,
and the PUT/GET/DELETE round-trip. Findings from these passes are ordinary
`Item`s, so they dedupe and render like database tests.

Optional modules use `plugin::Ctx` instead of reaching into `scan::run`
internals. `Ctx` exposes `get`, `request`, `status`, and `url`, and carries the
database directory for plugins that need their own data file (for example
`db_realms`). A module implements `pub async fn scan(&Ctx<'_>) -> Vec<Item>`
and is called once per scan after CGI discovery, when `ctx.cgidirs` is known.
The `--Plugins` list is Nikto syntax; negation (`-auth`) is the part plugins
need to honour.

### Dedupe and ordering

Two passes run before reporting:

1. `dedupe_semantic` implements Nikto's per-name suppression for findings that
   would otherwise repeat per response: cookie findings key on cookie name,
   uncommon-header findings on header name, certain header-presence findings on
   ID, and content-search findings on `(ID, URI)`.
2. A plain `(uri, message, method)` set removes exact duplicates introduced by
   overlapping tests.

Items are sorted by ID, then URI, then message, which makes reports stable and
lets the parity script diff sorted output.

### Reporting

`Item::rendered_message` appends a trailing period when missing, then appends
` See: <expanded refs>` when references exist. `expand_advisory_links` turns
CVE/CERT/MS identifiers into URLs. `report::render` switches on `Format`;
`report::write_to` creates the output file. `main` prints the summary line
(`items written`, request count, elapsed) even when `-o` is used.

## Extension points

### Add a database-driven test

Add a row to `db_tests` and, if it uses a new variable, a definition in
`db_variables`. No Rust change is needed for ordinary `CODE/BODY/HEADER/COOKIE`
tests; tuning, `--test-id`, expansion, soft-404 handling, sorting, and
reporting are already generic. If the test needs a new `@FUNCTION`, extend
`expand.rs` instead of hard-coding the URI into the database.

### Add a per-response check

Add a method to `Checks` in `checks.rs`, compile any patterns once in
`Checks::new`, and call it from `response_items`. Return `Item`s with the Nikto
ID and exact message text. If the finding should appear once per cookie,
header, or URI rather than once per response, add a key to `dedupe_semantic`.
Checks that need extra requests do not belong here; use a plugin pass instead.

### Add a multi-request plugin

1. Implement `pub async fn scan(ctx: &Ctx<'_>) -> Vec<Item>` in a module.
2. Build requests through `ctx.get/request/status` so the request counter,
   headers, TLS settings, and timeouts stay consistent.
3. Call it from `scan::run` after `Ctx` construction, next to the other plugin
   passes.
4. Honour `--Plugins` negation if the plugin is optional.
5. Cap the number of probes; a plugin must not turn one scan into an
   unbounded request storm.
6. Add a unit test for parsing/calculation and cover the happy path in
   `tests/cli.rs` or the fixture benchmark.

### Add a reporter

Extend `report::Format`, its `parse` mapping, and `render`. Keep the CSV header
and column order (`nikto_id,method,uri,message`) unless every consumer is
updated in the same change; the CI smoke step parses that file with
`csv.DictReader`.

### Add or extend a plugin module

`auth.rs`, `ssl.rs`, `mutations.rs`, and `extra.rs` are called from
`scan::run` next to the built-in passes. `Options` carries the corresponding
CLI settings (`auth`, `mutate`, `mutate_options`, `evasion`, `plugins`) and
`HttpClient` accepts the evasion string for path/header transforms. Keep a
module's findings as normal `Item`s so dedupe and rendering need no special
cases, and keep it behind its `--Plugins`/opt-in gate.

## Invariants to preserve

- Nikto IDs and message wording are the compatibility surface. A changed
  message breaks parity even when the finding is semantically the same.
- Every network operation goes through `HttpClient::fetch`; that is the only
  place the request counter increments.
- Compile regexes and lookup tables once per scan, not per job.
- A failed non-recon request is an error count, not a fatal error.
- Database loading failures must stay actionable ("pass --db ...").
- Integration tests depend on the binary's CLI contract; changing exit codes
  or help text should come with a `tests/cli.rs` update.
