# Changelog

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
