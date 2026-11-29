# Changelog

## 0.4.0 — 2026-11-29

### Added

- **NTLMv2 authentication** (Type 1/Type 3, MS-NLMP 4.2.4 test vectors) alongside basic and digest.
- **Legacy TLS probes**: raw ClientHello checks for TLS 1.0, TLS 1.1 and SSLv3 acceptance, with POODLE wording when a CBC suite is negotiated (`999950`–`999952`).
- **HTTP session features**: `--cookie-jar`, `--retries`, `--rate`, `--root`, and `-evasion R` random user agents.
- **Reporters**: `-F sql` (`report_sqlg` INSERT statements), Nikto-shaped CSV/XML, `schema_version` in JSON.
- **CLI**: `-Display V/1/2/3/4`, `--dbcheck`, `--fail-on-findings` (exit 2), IPv4 preference for `@IP`.
- **Tests**: five end-to-end fixtures (TLS, basic, digest, Spring Boot, cookies), DSL fuzz-smoke, 128 unit + 12 CLI + 5 e2e.
- **CI/packaging**: parity job running `bench-compare.sh`, `cargo audit`, Docker build job, tag-driven release matrix (musl, macOS, Windows), Dependabot, man page, deb helper.

### Changed

- Default `--concurrency` is 25 (was 100). 100 remains available and is still the fastest setting; 25 is the safer default for production targets.
- Truncated scans (`--maxtime`) are marked in text, JSON and the report.

### Fixed

- `--Display` output was parsed but never emitted.
- Clean clones could not build because `src/report.rs` was ignored by a `.gitignore` rule (0.3.2).


## 0.3.2 — 2026-11-29

### Fixed

- `src/report.rs` was excluded by a too-broad `.gitignore` rule (`report.*`),
  so a clean clone could not build. The output-file patterns are now anchored
  to the repository root.


## 0.3.1 — 2026-11-29

### Fixed

- `--list-plugins` reported 6,701 `db_tests` rows; the database parses 7,224.

### Changed

- README rebuilt around measured numbers: benchmark methodology, CPU, date,
  request counts, peak RSS, and the exact reproduction commands. The
  "no Rust port" claim now cites the search and its date.
- Release profile strips symbols (9.3 MB instead of 10.6 MB).
- Added `CONTRIBUTING.md`, `SECURITY.md`, crate metadata (repository, keywords,
  categories) and SARIF/`-Single` documentation.


## 0.3.0 — 2026-11-29

### Added

- `-Single <uri>`: scan exactly one path, skipping every plugin probe.
- `--list-plugins` and `--list-tests`: inventory commands that work without a target.
- `--completions <shell>`: bash, zsh, fish, powershell and elvish completion scripts.
- SARIF 2.1.0 reporter (`-F sarif`) for GitHub code scanning and Azure DevOps.
- `--append` to append to the report file instead of truncating it.
- `libc` SIGPIPE reset so `rnikto ... | head` exits quietly instead of panicking.


## 0.2.0 — 2026-11-29

### Added

- TLS plugin: certificate, protocol and cipher reporting (Nikto `ssl`).
- Authentication plugin: HTTP basic/digest guessing against `db_realms`
  (`-id user:pass`, ID 700500 family).
- Plugin ports: `springboot`, `sitefiles`, `optionsbleed`, `ms10_070`,
  `siebel`, `negotiate`, `apacheusers`, plus the remaining header/banner edge
  cases (`000477`, `999966`, `999983`–`999989`, `999100`) and the special
  banner paths (`000435`, `801010`, `980100`).
- `-mutate` modes 1–6 with `--mutate-options` dictionaries.
- `-evasion` modes 1–5, 7, 8 (anti-IDS path transforms). Modes 6, A and B
  need control over the raw request line and are accepted but ignored.
- `--Plugins` selection with Nikto semantics (`springboot,-auth`).
- `--progress` live request counter on stderr.
- Nikto-style single-dash long options (`-Tuning`, `-id`, `-mutate`).
- Wider `--db` autodiscovery (project-local `nikto/`, `~/.local/share/rnikto`,
  `~/.local/share/nikto`, `/usr/lib/nikto`).
- Integration tests, CI workflow, Dockerfile, benchmark comparison script.

### Changed

- `--id` now means auth credentials (Nikto parity); the test filter moved to
  `--test-id`.
- CSV output quotes every field; text banner uses the crate version.
- `--db` errors list every searched path.

### Fixed

- URL-normalisation no longer collapses `-evasion` dot segments (they are
  percent-encoded before the request is built).
