# Nikto coverage

Status of every Nikto 2.6.1 plugin against rnikto. "Ported" means the check runs
in the Rust engine and produces the same Nikto ID and message; it does not mean
every historical edge case of the Perl code is reproduced. Transport-level
limits are listed separately at the end.

## Fully ported

| Plugin | IDs / data | Notes |
|---|---|---|
| `tests` | all 6,701 `db_tests` entries | CSV loader, DSL matcher, `@VARIABLE` expansion, tuning filter, soft-404 suppression |
| `outdated` | `db_outdated` → 600xxx | version normalisation and comparison match `vereval()` |
| `msgs` | `db_server_msgs` → 800xxx, plus 000435, 801010, 980100 | banner advisories and special banner paths |
| `cookies` | 000029, 999961, 999991 | HttpOnly/Secure flags and IP leakage in cookie values |
| `options` | 000434, 999967, 999972, 999973, 999977, 999985, 999990 | Allow/Public parsing, WebDAV set, junk method, DEBUG, TRACE, PROPFIND |
| `robots` | 999996, 999997 | entry counting and reachability checks |
| `favicon` | 500xxx | md5 lookup in `db_favicon` (+ `/favicons/*`) |
| `multiple_index` | 740000 | md5 comparison of index files |
| `shellshock` | 999946–999949 | default-mode header injection |
| `put_del_test` | 999994, 999995 | PUT/GET/DELETE round-trip |
| `content_search` | `db_content_search` → 7505xx | runs on every response, once per (URI, test) |
| `cgi` | discovery | probes `@CGIDIRS`; disables CGI-heavy tests when none exist |
| `headers` (core) | 000287, 000427, 000433, 013587, 011799, 999100, 999104, 999945, 999971, 999979 | interesting headers, Link, CSP report-*, suggested headers, uncommon headers, Clacks, alt-svc, HSTS max-age=0, IP leakage in headers |
| `headers` (edge) | 000477, 999966, 999983, 999984, 999986, 999987, 999988, 999989 | Jetty inode, Translate: f, IIS/Exchange IP leaks, WebLogic Location, BREACH, HTTP/1.0 location |
| `ssl` | 000137, 999992, 999993, 999956, 999957 | certificate subject/issuer/SAN/validity/signature/key, protocol and cipher, wildcard and hostname mismatch, expiry |
| `springboot` | 750001–750004 | 16 actuator probes with JSON gating |
| `sitefiles` | 740001 | host-derived names, file-type and entropy confidence gate |
| `optionsbleed` | 740002 | bounded OPTIONS probing |
| `ms10_070` | 999959 | `.axd?d=` base64 padding transform |
| `siebel` | 999900–999903 | base.txt parsing, stats page, default files; soft-404 aware |
| `negotiate` | 999965 | `Accept:` alternates parsing |
| `apacheusers` | 000478, 000479, 999999 | `/~user` enumeration, only with a CGI directory |
| `auth` | 700500, `db_realms` rows | HTTP basic and digest guessing from `-id user:pass` |

TLS findings 999956/999957 (expired / expiring within 30 days) are an addition:
upstream Nikto reports the same data only inside the 000137 information row.

## Partially ported

| Plugin | Gap |
|---|---|
| `auth` | NTLM is detected and reported, not brute-forced (no MD4/RC4 in the dependency set). |
| `mutate` | Modes 1–6 and `-mutate-options` work; session splicing (mode 9) does not exist in Nikto 2.6.1 either. The request budget is capped at 2,000. |
| `evasion` | Modes 1–5, 7 and 8 rewrite the URI. Modes 6, A and B change the raw request-line separators, which a normal HTTP client cannot emit; they are accepted and ignored. |
| `headers` edge | 000477 needs a `0x1f` header value (dropped by the HTTP stack), 999983 sends `%5C` for a literal trailing backslash, 999984/999959 inspect the root response only. |

## Not ported

| Plugin | IDs | Why / impact |
|---|---|---|
| `ssl` deep probes | — | Heartbleed/POODLE/downgrade tests need raw TLS record control; rustls negotiates TLS 1.2/1.3 only. |
| report_sqlg / report_sqld | — | Database reporters are out of scope; text/JSON/CSV/XML/HTML are implemented. |
| `tests` mutations | 299998 | Covered by `-mutate` instead of the legacy tuning category. |

## Verification

Three fixtures in `bench/`:

1. `target.py` — 14 exposed files, Apache/PHP/OpenSSL banners, no CGI directory.
2. `target_full.py` — adds cookies, `Link`, `Alt-Svc`, `X-Clacks-Overhead`,
   uncommon header, OPTIONS methods, TRACE, robots entries, directory listing,
   multiple index files, shellshock and a known favicon.
3. `target_soft.py` — answers 200 to every path to test soft-404 suppression.

`scripts/bench-compare.sh` runs Perl Nikto and rnikto against a fixture,
normalises both outputs to `id|uri|message`, and diffs them. See
`docs/TESTING.md` for the exact commands.
