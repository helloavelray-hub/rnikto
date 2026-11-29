# Security policy

## Reporting a vulnerability in rnikto

Use GitHub's private vulnerability reporting on this repository
("Security" → "Report a vulnerability"). Please do not open a public issue for
a memory-safety, denial-of-service, or data-handling bug.

Include the rnikto version (`rnikto --version`), the platform, the target
fingerprint if relevant, and a minimal reproduction.

## Scope

`rnikto` is an active scanner: it sends thousands of requests, including
malicious-looking ones, to the host you point it at. Bugs that matter:

- crashes or unbounded memory use triggered by a malicious HTTP response,
- request amplification beyond the documented caps (mutations, auth),
- parsing bugs that could be exploited by a crafted `db_*` file.

Out of scope: findings produced against a target (that is the tool doing its
job), and behaviour that matches Nikto by design.

## Authorised use

Run rnikto only against systems you own or have written permission to test.
The tool has no built-in scope enforcement; that is the operator's job.
