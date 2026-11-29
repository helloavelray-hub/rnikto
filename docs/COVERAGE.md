# Nikto coverage

Status of every Nikto 2.6.1 plugin against rnikto. "Ported" means the check runs
in the Rust engine and produces the same Nikto ID and message; it does not mean
every historical edge case of the Perl code is reproduced. Transport-level
limits are listed separately at the end.

## Fully ported

| Plugin | IDs / data | Notes |
|---|---|---|
| `tests` | all 7,224 `db_tests` entries | CSV loader, DSL matcher, `@VARIABLE` expansion, tuning filter, soft-404 suppression |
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
| `ssl` | 000137, 999950–999952, 999956, 999957, 999992, 999993 | certificate subject/issuer/SAN/validity/signature/key, protocol and cipher, wildcard and hostname mismatch, expiry; raw ClientHello probes for TLS 1.0/1.1 and SSLv3 acceptance, POODLE wording when a CBC suite is negotiated |
| `springboot` | 750001–750004 | 16 actuator probes with JSON gating |
| `sitefiles` | 740001 | host-derived names, file-type and entropy confidence gate |
| `optionsbleed` | 740002 | bounded OPTIONS probing |
| `ms10_070` | 999959 | `.axd?d=` base64 padding transform |
| `siebel` | 999900–999903 | base.txt parsing, stats page, default files; soft-404 aware |
| `negotiate` | 999965 | `Accept:` alternates parsing |
| `apacheusers` | 000478, 000479, 999999 | `/~user` enumeration, only with a CGI directory |
| `auth` | 700500, `db_realms` rows | HTTP basic, digest and NTLMv2 guessing from `-id user:pass`, plus default-credential checks against `db_realms` |

TLS findings 999956/999957 (expired / expiring within 30 days) are an addition:
upstream Nikto reports the same data only inside the 000137 information row.

## Partially ported

| Plugin | Gap |
|---|---|
| `auth` | NTLMv1/DES, SPNEGO/Kerberos, MIC and channel binding are not implemented; NTLMv2 (the default on current IIS) is. |
| `mutate` | Modes 1–6 and `-mutate-options` work; session splicing (mode 9) does not exist in Nikto 2.6.1 either. The request budget is capped at 2,000. |
| `evasion` | Modes 1–5, 7 and 8 rewrite the URI. Modes 6, A and B change the raw request-line separators, which a normal HTTP client cannot emit; they are accepted and ignored. |
| `headers` edge | 000477 needs a `0x1f` header value (dropped by the HTTP stack), 999983 sends `%5C` for a literal trailing backslash, 999984/999959 inspect the root response only. |

## Reporters

| Format | Status |
|---|---|
| text | rnikto layout, Nikto-style |
| json | stable schema, `schema_version: "1"` |
| csv | Nikto `report_csv` header and quoting; message cell uses the plugin's backslash escaping |
| xml | `niktoscans`/`niktoscan`/`scandetails`/`item`; item bodies are text, not Nikto's child elements |
| html | rnikto layout |
| sarif | SARIF 2.1.0 |
| sql | `report_sqlg` INSERT statements (`nikto_table`, 10 columns) |

Console finding sets are identical across formats; the layouts are not
byte-identical to Nikto's reporters.

## Not ported

| Plugin | IDs | Why / impact |
|---|---|---|
| `ssl` active attacks | — | Heartbleed, BEAST, CCS injection, DROWN need a completed handshake and key material; rnikto stops after ServerHello. Protocol downgrade (TLS 1.0/1.1/SSLv3) and CBC-suite detection are implemented. |
| report_sqld | — | The database-writing reporter is out of scope; `-F sql` emits the `report_sqlg` INSERT format instead. |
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
