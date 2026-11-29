# Contributing

Thanks for taking the time to help. `rnikto` is a compatibility project first:
the goal is Nikto's behaviour, not a new scanner design, so most changes are
judged by "does it match Nikto?".

## Ground rules

- **Never invent a finding.** Every check must trace back to a Nikto plugin or
  database entry, with the same ID and wording. If a check is an addition, say
  so in a comment and in `docs/COVERAGE.md`.
- **Every number in the README is measured.** If you change performance or
  coverage claims, include the command that produced the number in the commit
  message.
- **No new runtime dependencies** without a note in the PR explaining what it
  replaces or why it is unavoidable.

## Development setup

```sh
git clone https://github.com/helloavelray-hub/rnikto
cd rnikto
git clone --depth 1 https://github.com/sullo/nikto /tmp/nikto
cargo build --release
./target/release/rnikto -h 127.0.0.1 -p 8099 --db /tmp/nikto/program/databases
```

## Before you open a PR

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --release
./scripts/bench-compare.sh          # must print "findings: identical"
```

The parity script takes about six minutes because it runs the Perl scanner on
the same fixture. CI runs a shorter smoke scan; run the full script locally when
you touch matching logic.

## Adding a plugin

1. Copy the Perl plugin's IDs, messages and references exactly. Check the
   wording against `program/plugins/nikto_<name>.plugin`.
2. Implement it in `src/extra.rs` when it is a small probe, or in a new module
   when it needs its own machinery (see `src/ssl.rs` and `src/auth.rs`).
3. Gate it behind `--Plugins` with the plugin name Nikto uses.
4. Respect the soft-404 body (`Ctx::soft_404`) so a server that answers 200 to
   everything does not produce false positives.
5. Add unit tests for the pure parts (parsing, message formatting, path
   generation) and, if the plugin makes several requests, a bounded cap.
6. Update `docs/COVERAGE.md`: move the row from "Not ported" to "Fully ported"
   or "Partially ported" with the limitation spelled out.

## Reporting bugs

Open an issue with:

- the command line you used (redact the target if it is not yours),
- the server banner if you can share it,
- `rnikto ... -F json` output, and the Nikto output for the same target when
  the bug is a parity problem.

For security issues in rnikto itself, follow `SECURITY.md` instead.
