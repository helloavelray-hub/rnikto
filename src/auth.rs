//! HTTP authentication checks (port of nikto_auth.plugin): credential guessing
//! against the realms advertised in a `WWW-Authenticate` header.
//!
//! Nikto only runs the auth plugin with operator-supplied credentials (`-id`,
//! here `Options::auth`), so without `-id` this module returns nothing. The CLI
//! credentials are tried first, then every matching entry from the shipped
//! `db_realms` default-credential database.
//!
//! Basic and Digest (RFC 2617, MD5 / MD5-sess, qop=auth) are implemented
//! locally. NTLM is deliberately not: NTLMv1/NTLMv2 needs MD4 (absent from the
//! dependency set) and the HMAC-MD5/RC4 construction, so an NTLM challenge is
//! reported and skipped instead of being guessed at.

use crate::model::Item;
use crate::plugin::Ctx;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use md5::{Digest, Md5};
use std::collections::HashSet;
use std::path::Path;

/// Hard cap on credential/realm probes (one HTTP request each).
const MAX_ATTEMPTS: usize = 50;
/// Hard cap on the unauthenticated probes used to discover a 401 realm.
const MAX_REALM_PROBES: usize = 10;
/// Nikto's ID for credentials supplied on the command line. The realm report
/// uses the same family so consumers that key on 7005xx see both.
const CLI_ID: &str = "700500";

/// One entry of `db_realms`, or the operator's `-id` credential.
#[derive(Debug, Clone)]
struct Credential {
    nikto_id: String,
    /// Realm pattern from the database; `@ANY` matches every realm.
    realm: String,
    id: String,
    password: String,
    message: String,
    /// True for credentials supplied with `-id` (never guessed from db_realms).
    cli: bool,
}

/// Parsed `WWW-Authenticate` challenge.
#[derive(Debug, Clone, Default)]
struct Challenge {
    scheme: String,
    realm: String,
    params: Vec<(String, String)>,
}

impl Challenge {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Load the default-credential database. `db::Databases` does not load
/// db_realms, so it is parsed here with the same CSV rules.
fn load_realms(dir: &Path) -> Vec<Credential> {
    let Ok(raw) = std::fs::read_to_string(dir.join("db_realms")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.starts_with('"') {
            continue;
        }
        let fields = crate::db::parse_csv_line(line);
        if fields.len() < 5 || fields[0] == "nikto_id" {
            continue;
        }
        out.push(Credential {
            nikto_id: crate::db::unescape_field(&fields[0]),
            realm: crate::db::unescape_field(&fields[1]),
            id: crate::db::unescape_field(&fields[2]),
            password: crate::db::unescape_field(&fields[3]),
            message: crate::db::unescape_field(&fields[4]),
            cli: false,
        });
    }
    out
}

/// `-id user:pass`, `-id user:pass:realm`, or several such specs joined with
/// `;`. A missing password means the empty password, matching Nikto's
/// Text::ParseWords handling.
fn parse_cli_credentials(raw: &str) -> Vec<Credential> {
    let mut out = Vec::new();
    for spec in raw.split(';') {
        let spec = spec.trim();
        if spec.is_empty() {
            continue;
        }
        let mut parts = spec.splitn(3, ':');
        let id = parts.next().unwrap_or("").to_string();
        let password = parts.next().unwrap_or("").to_string();
        let realm = parts
            .next()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or("@ANY")
            .to_string();
        if id.is_empty() && password.is_empty() {
            continue;
        }
        out.push(Credential {
            nikto_id: CLI_ID.to_string(),
            realm,
            id,
            password,
            message: "Credentials provided via CLI.".to_string(),
            cli: true,
        });
    }
    out
}

/// Nikto treats the database realm as a pattern (its Perl code interpolates it
/// into a regex, which breaks on realms containing `+` or `(`). A plain
/// case-insensitive substring match is both safer and what the plugin means.
fn realm_matches(entry_realm: &str, realm: &str) -> bool {
    entry_realm == "@ANY"
        || realm
            .to_ascii_lowercase()
            .contains(&entry_realm.to_ascii_lowercase())
}

/// Split a `WWW-Authenticate` value into scheme + parameters. Only the first
/// challenge is used, like the Perl plugin.
fn parse_challenge(header: &str) -> Challenge {
    let trimmed = header.trim();
    let (scheme, rest) = match trimmed.find(char::is_whitespace) {
        Some(i) => (&trimmed[..i], &trimmed[i..]),
        None => (trimmed, ""),
    };
    // A header without a scheme ("realm=\"x\"") is treated as Basic.
    let (scheme, rest) = if !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphabetic()) {
        (scheme.to_ascii_lowercase(), rest)
    } else {
        (String::new(), trimmed)
    };
    let params = parse_auth_params(rest);
    let realm = params
        .iter()
        .find(|(k, _)| k == "realm")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    Challenge {
        scheme,
        realm,
        params,
    }
}

/// Comma-separated `key=value` segments, respecting quoted commas.
fn split_quoted(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() < 2 || !value.starts_with('"') || !value.ends_with('"') {
        return value.to_string();
    }
    let inner = &value[1..value.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_auth_params(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for segment in split_quoted(input) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((key, value)) = segment.split_once('=') else {
            // A bare token starts the next challenge ("Basic ...").
            break;
        };
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        out.push((key, unquote(value)));
    }
    out
}

fn md5_hex(data: &str) -> String {
    format!("{:x}", Md5::digest(data.as_bytes()))
}

/// Inputs for one RFC 2617 digest calculation.
struct DigestRequest<'a> {
    user: &'a str,
    realm: &'a str,
    password: &'a str,
    method: &'a str,
    uri: &'a str,
    nonce: &'a str,
    /// `Some("auth")` selects the qop form; `None` is the RFC 2069 form.
    qop: Option<&'a str>,
    nc: &'a str,
    cnonce: &'a str,
    md5_sess: bool,
}

fn digest_response(req: &DigestRequest<'_>) -> String {
    let mut ha1 = md5_hex(&format!("{}:{}:{}", req.user, req.realm, req.password));
    if req.md5_sess {
        ha1 = md5_hex(&format!("{ha1}:{}:{}", req.nonce, req.cnonce));
    }
    let ha2 = md5_hex(&format!("{}:{}", req.method, req.uri));
    match req.qop {
        Some(qop) => md5_hex(&format!(
            "{ha1}:{}:{}:{}:{qop}:{ha2}",
            req.nonce, req.nc, req.cnonce
        )),
        None => md5_hex(&format!("{ha1}:{}:{ha2}", req.nonce)),
    }
}

fn quote_header_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn basic_authorization(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
}

fn random_hex(len: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| format!("{:x}", rng.gen_range(0..16u8)))
        .collect()
}

/// Build a Digest Authorization header, or `None` when the challenge cannot be
/// answered (missing nonce, or only qop=auth-int which is not implemented).
fn digest_authorization(
    challenge: &Challenge,
    user: &str,
    password: &str,
    method: &str,
    uri: &str,
) -> Option<String> {
    let nonce = challenge.param("nonce")?.to_string();
    let realm = challenge.param("realm").unwrap_or("").to_string();
    let algorithm = challenge.param("algorithm").unwrap_or("MD5").to_string();
    let md5_sess = algorithm.eq_ignore_ascii_case("MD5-sess");
    let qop = match challenge.param("qop") {
        None => None,
        Some(list) => {
            if !list
                .split(',')
                .any(|q| q.trim().eq_ignore_ascii_case("auth"))
            {
                return None;
            }
            Some("auth")
        }
    };
    let cnonce = random_hex(16);
    let nc = "00000001";
    let response = digest_response(&DigestRequest {
        user,
        realm: &realm,
        password,
        method,
        uri,
        nonce: &nonce,
        qop,
        nc,
        cnonce: &cnonce,
        md5_sess,
    });

    let mut header = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\"",
        quote_header_value(user),
        quote_header_value(&realm),
        quote_header_value(&nonce),
        quote_header_value(uri),
        response
    );
    if let Some(qop) = qop {
        header.push_str(&format!(
            ", qop={qop}, nc={nc}, cnonce=\"{}\"",
            quote_header_value(&cnonce)
        ));
    }
    if let Some(opaque) = challenge.param("opaque") {
        header.push_str(&format!(", opaque=\"{}\"", quote_header_value(opaque)));
    }
    if !algorithm.is_empty() {
        header.push_str(&format!(", algorithm={algorithm}"));
    }
    Some(header)
}

/// Candidate URIs that commonly answer 401. Nikto's auth hook is driven by the
/// 401s its test corpus happens to produce; a small fixed probe set keeps this
/// module self-contained without firing hundreds of requests.
fn realm_probe_uris(ctx: &Ctx<'_>) -> Vec<String> {
    let mut uris = vec!["/".to_string()];
    if let Some(admin) = ctx.db.variables.get("@ADMIN") {
        uris.extend(admin.split_whitespace().take(3).map(str::to_string));
    }
    uris.extend(ctx.cgidirs.split_whitespace().take(2).map(str::to_string));
    for path in [
        "/manager/html",
        "/server-status",
        "/secure/",
        "/private/",
        "/.htaccess",
    ] {
        uris.push(path.to_string());
    }
    let mut seen = HashSet::new();
    uris.retain(|uri| seen.insert(uri.to_ascii_lowercase()));
    uris
}

/// `-Plugins ...,-auth` disables this module. Only negation matters here: the
/// module is already opt-in through `-id`.
fn plugin_disabled(list: Option<&str>, name: &str) -> bool {
    let Some(list) = list else { return false };
    list.split([',', ';']).any(|token| {
        let token = token.trim();
        let Some(rest) = token.strip_prefix('-') else {
            return false;
        };
        let plugin = rest.split(['(', ':', '=']).next().unwrap_or("").trim();
        plugin.eq_ignore_ascii_case(name)
    })
}

/// Scan a target with the operator's `-id` credentials against every realm
/// advertised by a 401 response.
pub async fn scan(ctx: &Ctx<'_>) -> Vec<Item> {
    if plugin_disabled(ctx.opts.plugins.as_deref(), "auth") {
        return Vec::new();
    }
    let Some(raw_credentials) = ctx.opts.auth.as_deref() else {
        return Vec::new();
    };
    let mut credentials = parse_cli_credentials(raw_credentials);
    if credentials.is_empty() {
        return Vec::new();
    }
    credentials.extend(load_realms(ctx.db_dir));

    let mut items = Vec::new();
    let mut seen_realms: HashSet<String> = HashSet::new();
    let mut checked: HashSet<usize> = HashSet::new();
    let mut attempts = 0usize;
    for uri in realm_probe_uris(ctx).into_iter().take(MAX_REALM_PROBES) {
        if attempts >= MAX_ATTEMPTS {
            break;
        }
        let Some(response) = ctx.get(&uri).await else {
            continue;
        };
        if response.status != 401 {
            continue;
        }
        let Some(raw_auth) = response.header("www-authenticate") else {
            continue;
        };
        if raw_auth.trim().is_empty() {
            continue;
        }

        let challenge = parse_challenge(raw_auth);
        let realm = challenge.realm.clone();
        let scheme = if challenge.scheme.is_empty() {
            "basic".to_string()
        } else {
            challenge.scheme.clone()
        };
        let realm_key = format!("{scheme}\u{0}{}", realm.to_ascii_lowercase());
        if !seen_realms.insert(realm_key) {
            continue;
        }

        items.push(Item::new(
            CLI_ID,
            "GET",
            &uri,
            format!(
                "{uri} - Requires Authentication for realm '{realm}' ({scheme} authentication)"
            ),
            "",
        ));

        // NTLM cannot be answered without MD4/RC4; report and move on.
        if scheme == "ntlm" {
            continue;
        }

        for (index, credential) in credentials.iter().enumerate() {
            if attempts >= MAX_ATTEMPTS {
                break;
            }
            if checked.contains(&index) || !realm_matches(&credential.realm, &realm) {
                continue;
            }
            // Nikto falls back to Basic for unknown schemes, which is also the
            // only sensible guess for a bare realm.
            let authorization = if scheme == "digest" {
                digest_authorization(
                    &challenge,
                    &credential.id,
                    &credential.password,
                    "GET",
                    &uri,
                )
            } else {
                Some(basic_authorization(&credential.id, &credential.password))
            };
            let Some(value) = authorization else {
                continue;
            };

            attempts += 1;
            let headers = [("authorization".to_string(), value)];
            let Some(result) = ctx.request("GET", &uri, &headers, "").await else {
                continue;
            };
            // Same acceptance test as nikto_auth: any non-401/403/500 answer
            // means the credentials were accepted.
            if matches!(result.status, 401 | 403 | 500) {
                continue;
            }

            checked.insert(index);
            let message = if credential.cli {
                format!(
                    "Successfully authenticated to realm '{realm}' with user-supplied credentials."
                )
            } else if credential.id.is_empty() && credential.password.is_empty() {
                format!(
                    "Blank credentials found at {uri}, {}: {}.",
                    credential.realm, credential.message
                )
            } else {
                format!(
                    "{uri}: Default account found for '{realm}' at (ID '{}', PW '{}'). {}.",
                    credential.id, credential.password, credential.message
                )
            };
            let references = if credential.cli { "" } else { "CWE-16" };
            items.push(Item::new(
                &credential.nikto_id,
                "GET",
                &uri,
                message,
                references,
            ));
            // One accepted credential per realm is enough, like the Perl loop.
            break;
        }
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_rfc2617_example() {
        // RFC 2617 section 3.5: Mufasa / Circle Of Life, qop=auth.
        let response = digest_response(&DigestRequest {
            user: "Mufasa",
            realm: "testrealm@host.com",
            password: "Circle Of Life",
            method: "GET",
            uri: "/dir/index.html",
            nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            qop: Some("auth"),
            nc: "00000001",
            cnonce: "0a4f113b",
            md5_sess: false,
        });
        assert_eq!(response, "6629fae49393a05397450978507c4ef1");
    }

    #[test]
    fn digest_without_qop_uses_rfc2069_form() {
        // HA1 = md5("u:r:p"), HA2 = md5("GET:/"), response = md5(HA1:nonce:HA2).
        let response = digest_response(&DigestRequest {
            user: "u",
            realm: "r",
            password: "p",
            method: "GET",
            uri: "/",
            nonce: "abc",
            qop: None,
            nc: "00000001",
            cnonce: "deadbeef",
            md5_sess: false,
        });
        let ha1 = md5_hex("u:r:p");
        let ha2 = md5_hex("GET:/");
        assert_eq!(response, md5_hex(&format!("{ha1}:abc:{ha2}")));
    }

    #[test]
    fn basic_challenge_is_parsed() {
        let challenge = parse_challenge(r#"Basic realm="Restricted Area""#);
        assert_eq!(challenge.scheme, "basic");
        assert_eq!(challenge.realm, "Restricted Area");
    }

    #[test]
    fn digest_challenge_keeps_nonce_and_qop() {
        let challenge = parse_challenge(
            r#"Digest realm="x", nonce="n1", qop="auth,auth-int", opaque="abc", algorithm=MD5"#,
        );
        assert_eq!(challenge.scheme, "digest");
        assert_eq!(challenge.realm, "x");
        assert_eq!(challenge.param("nonce"), Some("n1"));
        assert_eq!(challenge.param("opaque"), Some("abc"));
        assert_eq!(challenge.param("algorithm"), Some("MD5"));
    }

    #[test]
    fn header_without_scheme_defaults_to_basic_realm() {
        let challenge = parse_challenge(r#"realm="x""#);
        assert_eq!(challenge.scheme, "");
        assert_eq!(challenge.realm, "x");
    }

    #[test]
    fn cli_credentials_split_on_semicolon() {
        let creds = parse_cli_credentials("admin:secret;root:toor:Tomcat");
        assert_eq!(creds.len(), 2);
        assert_eq!(creds[0].id, "admin");
        assert_eq!(creds[0].password, "secret");
        assert_eq!(creds[0].realm, "@ANY");
        assert_eq!(creds[1].realm, "Tomcat");
        assert!(creds.iter().all(|c| c.cli && c.nikto_id == CLI_ID));
    }

    #[test]
    fn realm_patterns_match_case_insensitively() {
        assert!(realm_matches("@ANY", "anything"));
        assert!(realm_matches("Tomcat", "Apache Tomcat Manager"));
        assert!(!realm_matches("Tomcat", "Apache Manager"));
    }

    #[test]
    fn negative_plugin_entry_disables_auth() {
        assert!(plugin_disabled(Some("springboot,-auth"), "auth"));
        assert!(!plugin_disabled(Some("springboot,+auth"), "auth"));
        assert!(!plugin_disabled(Some("-tests"), "auth"));
        assert!(!plugin_disabled(None, "auth"));
    }
}
