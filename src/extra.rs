//! Small single-purpose plugins ported from Nikto: springboot, sitefiles,
//! optionsbleed, ms10_070, siebel, negotiate, apacheusers and the remaining
//! header/banner edge cases.
//!
//! Every plugin honours Nikto's `-Plugins` selection syntax (`springboot,-auth`):
//! a disabled plugin performs no requests and emits no items.

use crate::model::{Item, Response};
use crate::plugin::Ctx;
use base64::Engine as _;
use futures::stream::{self, StreamExt};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

/// The plugins here are lightweight probes. Keep the in-flight count small so
/// they never compete with the main db_tests pool.
const MAX_IN_FLIGHT: usize = 8;
/// Nikto's sitefiles candidate list is unbounded (hostname-derived). Bound it
/// so a long FQDN cannot turn one plugin into thousands of requests.
const MAX_SITEFILE_CANDIDATES: usize = 240;
/// Nikto tries every Siebel application x language pair (80 x 40). Only used
/// when `siebel(enumerate)` is passed; stop after the first hit or this cap.
const MAX_SIEBEL_PROBES: usize = 512;

// ---------------------------------------------------------------------------
// Plugin selection (`-Plugins`)
// ---------------------------------------------------------------------------

/// Nikto `-Plugins` selection. Positive entries restrict the run to that set;
/// negative entries always win. With no positive entry everything is enabled,
/// except for the explicit `@@NONE` macro.
#[derive(Debug, Default, Clone)]
struct PluginSelection {
    include: BTreeSet<String>,
    exclude: BTreeSet<String>,
    params: HashMap<String, HashMap<String, String>>,
    none: bool,
}

impl PluginSelection {
    fn parse(raw: Option<&str>) -> Self {
        let mut sel = Self::default();
        let Some(raw) = raw else { return sel };
        for token in split_plugin_tokens(raw) {
            let (negative, rest) = match token.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, token.strip_prefix('+').unwrap_or(&token)),
            };
            let (name, params) = split_plugin_params(rest);
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if name == "@@none" {
                sel.none = true;
                continue;
            }
            // @@ALL / @@DEFAULT are "everything"; anything else starting with
            // @@ is an unknown macro, which Nikto drops.
            if name.starts_with("@@") {
                continue;
            }
            if negative {
                sel.exclude.insert(name);
            } else {
                if !params.is_empty() {
                    sel.params.insert(name.clone(), params);
                }
                sel.include.insert(name);
            }
        }
        sel
    }

    fn enabled(&self, name: &str) -> bool {
        if self.none {
            return false;
        }
        let name = name.to_ascii_lowercase();
        if self.exclude.contains(&name) {
            return false;
        }
        if self.include.is_empty() {
            return true;
        }
        self.include.contains(&name)
    }

    fn param(&self, plugin: &str, key: &str) -> Option<&str> {
        self.params
            .get(&plugin.to_ascii_lowercase())?
            .get(key)
            .map(String::as_str)
    }
}

/// Split on `;` and `,` but not inside plugin parameter parentheses, because
/// Nikto parameters are themselves comma separated.
fn split_plugin_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    for c in raw.chars() {
        match c {
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            ';' | ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

fn split_plugin_params(token: &str) -> (&str, HashMap<String, String>) {
    let Some(open) = token.find('(') else {
        return (token, HashMap::new());
    };
    let name = &token[..open];
    let inner = token[open + 1..].trim_end_matches(')');
    let mut params = HashMap::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once(':') {
            Some((k, v)) => {
                params.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
            // Bare `enumerate` means "on", like Nikto's parameters.
            None => {
                params.insert(part.to_ascii_lowercase(), "1".to_string());
            }
        }
    }
    (name, params)
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn scan(ctx: &Ctx<'_>) -> Vec<Item> {
    let sel = PluginSelection::parse(ctx.opts.plugins.as_deref());
    let mut items = Vec::new();

    if sel.enabled("springboot") {
        items.extend(springboot(ctx).await);
    }
    if sel.enabled("sitefiles") {
        items.extend(sitefiles(ctx).await);
    }
    if sel.enabled("optionsbleed") {
        items.extend(optionsbleed(ctx).await);
    }
    if sel.enabled("siebel") {
        items.extend(siebel(ctx, &sel).await);
    }
    if sel.enabled("negotiate") {
        items.extend(negotiate(ctx).await);
    }
    if sel.enabled("apacheusers") {
        items.extend(apacheusers(ctx).await);
    }

    // msgs / ms10_070 / the ETag check all operate on the root response.
    // Fetch it once, and only when at least one of them is enabled.
    let need_root = sel.enabled("msgs") || sel.enabled("ms10_070") || sel.enabled("headers");
    let root = if need_root { ctx.get("/").await } else { None };

    if let Some(root) = &root {
        if sel.enabled("msgs") {
            items.extend(msgs(ctx, root).await);
        }
        if sel.enabled("ms10_070") {
            items.extend(ms10_070(root));
        }
        if sel.enabled("headers") {
            items.extend(etag_check(root));
        }
    }
    if sel.enabled("headers") {
        items.extend(headers_scan(ctx).await);
    }

    items
}

// ---------------------------------------------------------------------------
// nikto_springboot.plugin — 750001..750004
// ---------------------------------------------------------------------------

const SPRINGBOOT_ENDPOINTS: &[&str] = &[
    "/actuator",
    "/actuator/health",
    "/actuator/info",
    "/actuator/env",
    "/actuator/mappings",
    "/actuator/metrics",
    "/actuator/beans",
    "/actuator/configprops",
    "/actuator/loggers",
    "/actuator/threaddump",
    "/actuator/auditevents",
    "/actuator/httptrace",
    "/actuator/scheduledtasks",
    "/actuator/heapdump",
    "/actuator/jolokia",
    "/actuator/prometheus",
];

const SPRINGBOOT_REF: &str = "https://docs.spring.io/spring-boot/docs/current/actuator-api/html/";

async fn springboot(ctx: &Ctx<'_>) -> Vec<Item> {
    let proto = if ctx.ssl { "https" } else { "http" };
    let mut items = Vec::new();

    for endpoint in SPRINGBOOT_ENDPOINTS {
        let Some(resp) = ctx.get(endpoint).await else {
            continue;
        };
        if resp.status != 200 {
            continue;
        }
        let ct = resp.header("content-type").unwrap_or("");
        if !ct.to_ascii_lowercase().contains("application/json") && !starts_json(&resp.body) {
            continue;
        }
        let Ok(json) = serde_json::from_str::<Value>(&resp.body) else {
            continue;
        };

        match *endpoint {
            "/actuator" => {
                let Some(links) = json.get("_links").and_then(Value::as_object) else {
                    continue;
                };
                for link in links.values() {
                    let href = match link.get("href").and_then(Value::as_str) {
                        Some(h) if !h.is_empty() => h,
                        _ => continue,
                    };
                    let report =
                        local_actuator_link(href, proto, &ctx.target.host, ctx.target.port)
                            .unwrap_or_else(|| href.to_string());
                    items.push(Item::new(
                        "750001",
                        "GET",
                        &report,
                        format!(
                            "{report}: Spring Boot Actuator endpoint discovered via /actuator _links."
                        ),
                        SPRINGBOOT_REF,
                    ));
                }
            }
            "/actuator/health" => {
                if json.get("status").and_then(Value::as_str) == Some("UP") {
                    items.push(Item::new(
                        "750002",
                        "GET",
                        endpoint,
                        format!("{endpoint}: Spring Boot Actuator health endpoint exposed"),
                        "https://docs.spring.io/spring-boot/docs/current/actuator-api/html/#health",
                    ));
                }
            }
            "/actuator/info" => {
                if let Some(version) = json
                    .get("build")
                    .and_then(Value::as_object)
                    .and_then(|build| build.get("version"))
                    .and_then(Value::as_str)
                {
                    items.push(Item::new(
                        "750003",
                        "GET",
                        endpoint,
                        format!("{endpoint}: Spring Boot Actuator info endpoint exposed (build version: {version})"),
                        "https://docs.spring.io/spring-boot/docs/current/actuator-api/html/#info",
                    ));
                }
            }
            _ => {
                if let Some(obj) = json.as_object() {
                    if !obj.is_empty() {
                        items.push(Item::new(
                            "750004",
                            "GET",
                            endpoint,
                            format!(
                                "{endpoint}: Spring Boot Actuator endpoint exposed (valid JSON response)"
                            ),
                            SPRINGBOOT_REF,
                        ));
                    }
                }
            }
        }
    }
    items
}

/// The Perl plugin reports same-host `_links` hrefs by their path only, and
/// external hrefs in full.
fn local_actuator_link(href: &str, proto: &str, host: &str, port: u16) -> Option<String> {
    let rest = href.strip_prefix(&format!("{proto}://{host}"))?;
    let rest = rest.strip_prefix(&format!(":{port}")).unwrap_or(rest);
    if rest.starts_with('/') {
        Some(rest.to_string())
    } else {
        None
    }
}

fn starts_json(body: &str) -> bool {
    let t = body.trim_start();
    t.starts_with('{') || t.starts_with('[')
}

// ---------------------------------------------------------------------------
// nikto_sitefiles.plugin — 740001
// ---------------------------------------------------------------------------

const SITE_EXTS: &[&str] = &[
    "jks", "cer", "pem", "zip", "tar", "tar.gz", "gz", "tgz", "tar.bz2", "tar.lzma", "bz2", "lzma",
    "egg", "war", "sql",
];

const SITEFILES_REF: &str = "https://cwe.mitre.org/data/definitions/530.html";

async fn sitefiles(ctx: &Ctx<'_>) -> Vec<Item> {
    let names = sitefile_names(&ctx.target.host, ctx.opts.vhost.as_deref(), &ctx.target.ip);
    let mut seen = BTreeSet::new();
    let mut paths = Vec::new();
    'outer: for name in &names {
        for ext in SITE_EXTS {
            let candidate = format!("{name}.{ext}");
            if seen.insert(candidate.to_ascii_lowercase()) {
                paths.push(format!("/{candidate}"));
            }
            if paths.len() >= MAX_SITEFILE_CANDIDATES {
                break 'outer;
            }
        }
    }

    let responses: Vec<(String, Option<Response>)> = stream::iter(paths)
        .map(|path| async move {
            let resp = ctx.get(&path).await;
            (path, resp)
        })
        .buffer_unordered(MAX_IN_FLIGHT)
        .collect()
        .await;

    let mut items = Vec::new();
    for (path, resp) in responses {
        let Some(resp) = resp else { continue };
        let ct = resp.header("content-type").unwrap_or("");
        let ct_lower = ct.to_ascii_lowercase();
        let body = resp.body.as_bytes();

        let condition1 = ct_lower.starts_with("application/");
        // Nikto also excludes its soft-404 map here; without the scanner's
        // probe body we rely on the file-type validation below to reject
        // error pages.
        let condition2 = resp.status == 200
            && !body.is_empty()
            && (ct.is_empty() || !ct_lower.starts_with("text/"));

        if !(condition1 || condition2) {
            continue;
        }
        if !is_likely_real_file(body, &path) {
            continue;
        }
        let confidence = file_confidence(body, &path);
        if confidence < 60 {
            continue;
        }
        items.push(Item::new(
            "740001",
            "GET",
            &path,
            format!(
                "{path}: Potentially interesting backup/cert file found.  [Confidence: {confidence}%]"
            ),
            SITEFILES_REF,
        ));
    }
    items
}

/// Port of the name generation at the top of nikto_sitefiles().
fn sitefile_names(host: &str, vhost: Option<&str>, ip: &str) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for base in [Some(host), vhost].into_iter().flatten() {
        if base.is_empty() {
            continue;
        }
        names.insert(base.to_string());
        if let Some(stripped) = strip_www(base) {
            names.insert(stripped.to_string());
        }
        names.insert(base.replace('.', "_"));
        let mut prefix = String::new();
        let mut suffix = String::new();
        for bit in base.split('.') {
            names.insert(bit.to_string());
            prefix.push_str(bit);
            if !suffix.is_empty() {
                suffix.push('.');
            }
            suffix.push_str(bit);
            names.insert(prefix.clone());
            names.insert(suffix.clone());
        }
    }
    for extra in ["backup", "site", "archive", "database", "dump", ip] {
        names.insert(extra.to_string());
    }
    names
        .into_iter()
        .filter(|n| {
            !n.is_empty()
                && n.len() >= 2
                && n.len() <= 75
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-'))
        })
        .collect()
}

/// `s/^www(?:\d+)?\.//`
fn strip_www(host: &str) -> Option<&str> {
    let rest = host.strip_prefix("www")?;
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    rest[digits..].strip_prefix('.')
}

/// Port of detect_file_type(). Nikto works on bytes; `Response::body` is a
/// lossy UTF-8 string, so high-byte magic (gzip/jks/...) rarely survives.
fn detect_file_type(content: &[u8], uri: &str) -> &'static str {
    if content.is_empty() {
        return "empty";
    }
    let first = &content[..content.len().min(64)];

    if first.starts_with(b"PK\x03\x04")
        || first.starts_with(b"PK\x05\x06")
        || first.starts_with(b"PK\x07\x08")
    {
        return "zip";
    }
    if first.starts_with(&[0x1f, 0x8b]) {
        return "gz";
    }
    if first.starts_with(b"BZh") {
        return "bz2";
    }
    if first.starts_with(&[0x5d, 0x00, 0x00]) {
        return "lzma";
    }
    if pem_header(first) {
        return "pem";
    }
    if first.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) {
        return "jks";
    }
    if sql_header(first) {
        return "sql";
    }

    if content.len() >= 265 && content[257..265].starts_with(b"ustar") {
        return "tar";
    }

    let lower = uri.to_ascii_lowercase();
    if lower.ends_with(".tar") {
        if content.len().is_multiple_of(512) && content.len() >= 512 {
            let last = &content[content.len() - 512..];
            if last.iter().all(|b| *b == 0) {
                return "tar";
            }
        }
        if content.len() >= 512 {
            let name = content[..100].split(|b| *b == 0).next().unwrap_or(&[]);
            if !name.is_empty() && name.iter().all(|b| (0x20..=0x7e).contains(b)) {
                return "tar";
            }
        }
    }

    if (lower.ends_with(".tar.gz") || lower.ends_with(".tgz")) && first.starts_with(&[0x1f, 0x8b]) {
        return "tar.gz";
    }
    if lower.ends_with(".tar.bz2") && first.starts_with(b"BZh") {
        return "tar.bz2";
    }
    if lower.ends_with(".tar.lzma") && first.starts_with(&[0x5d, 0x00, 0x00]) {
        return "tar.lzma";
    }

    if html_header(first) {
        return "html";
    }

    if content.len() < 10000
        && first
            .iter()
            .all(|b| (0x20..=0x7e).contains(b) || b.is_ascii_whitespace())
    {
        return "text";
    }

    if has_binary_run(first) {
        return "binary";
    }

    "unknown"
}

fn pem_header(first: &[u8]) -> bool {
    const KINDS: &[&str] = &[
        "CERTIFICATE",
        "RSA PRIVATE KEY",
        "DSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "PRIVATE KEY",
        "PUBLIC KEY",
    ];
    let Some(rest) = first.strip_prefix(b"-----BEGIN ") else {
        return false;
    };
    KINDS.iter().any(|kind| {
        rest.len() >= kind.len() + 5
            && rest[..kind.len()].eq_ignore_ascii_case(kind.as_bytes())
            && &rest[kind.len()..kind.len() + 5] == b"-----"
    })
}

fn sql_header(first: &[u8]) -> bool {
    [
        "CREATE", "INSERT", "UPDATE", "DELETE", "SELECT", "DROP", "ALTER",
    ]
    .iter()
    .any(|kw| starts_with_ci(first, kw))
        || first.starts_with(b"--")
        || first.starts_with(b"/*")
}

fn html_header(first: &[u8]) -> bool {
    ["<!DOCTYPE", "<html", "<head", "<body", "<title"]
        .iter()
        .any(|tag| starts_with_ci(first, tag))
}

fn starts_with_ci(hay: &[u8], needle: &str) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

fn has_binary_run(bytes: &[u8]) -> bool {
    let mut run = 0usize;
    for b in bytes {
        let control =
            *b <= 0x08 || *b == 0x0b || *b == 0x0c || (0x0e..=0x1f).contains(b) || *b >= 0x7f;
        if control {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn expected_type(uri: &str) -> Option<&'static str> {
    let lower = uri.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Some("tar.gz");
    }
    if lower.ends_with(".tar.bz2") {
        return Some("tar.bz2");
    }
    if lower.ends_with(".tar.lzma") {
        return Some("tar.lzma");
    }
    const SIMPLE: [&str; 10] = [
        "zip", "tar", "gz", "bz2", "lzma", "egg", "war", "pem", "jks", "sql",
    ];
    SIMPLE
        .iter()
        .copied()
        .find(|ext| lower.ends_with(&format!(".{ext}")))
}

fn allowed_types(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "zip" => &["zip", "binary"],
        "tar" => &["tar", "binary"],
        "gz" => &["gz", "binary"],
        "bz2" => &["bz2", "binary"],
        "lzma" => &["lzma", "binary"],
        "egg" => &["egg", "zip", "binary"],
        "war" => &["war", "zip", "binary"],
        "pem" => &["pem", "text"],
        "jks" => &["jks", "binary"],
        "sql" => &["sql", "text"],
        "tar.gz" => &["gz", "binary"],
        "tar.bz2" => &["bz2", "binary"],
        "tar.lzma" => &["lzma", "binary"],
        _ => return None,
    })
}

fn is_likely_real_file(content: &[u8], uri: &str) -> bool {
    if content.len() < 20 {
        return false;
    }
    let detected = detect_file_type(content, uri);
    match expected_type(uri) {
        Some(kind) => match allowed_types(kind) {
            Some(allowed) => allowed.contains(&detected),
            None => detected != "html",
        },
        None => {
            if detected == "html" {
                return false;
            }
            matches!(
                detected,
                "binary"
                    | "zip"
                    | "tar"
                    | "gz"
                    | "bz2"
                    | "lzma"
                    | "egg"
                    | "war"
                    | "pem"
                    | "jks"
                    | "sql"
            )
        }
    }
}

fn file_confidence(content: &[u8], uri: &str) -> i32 {
    let detected = detect_file_type(content, uri);
    let mut confidence = 0i32;
    match detected {
        "zip" | "tar" | "gz" | "bz2" | "lzma" | "egg" | "war" | "jks" => confidence += 90,
        "pem" => confidence += 85,
        "sql" => confidence += 80,
        "binary" => confidence += 70,
        "html" => confidence -= 50,
        _ => {}
    }
    if content.len() > 1000 {
        confidence += 10;
    }
    if content.len() < 100 {
        confidence -= match detected {
            "sql" => 10,
            "lzma" => 5,
            _ => 20,
        };
    }
    let entropy = shannon_entropy(content);
    if entropy > 7.0 {
        confidence += 15;
    }
    if entropy < 3.0 {
        confidence -= if detected == "lzma" { 10 } else { 20 };
    }
    confidence.clamp(0, 100)
}

/// Shannon entropy over at most 16KB, sampled start/middle/end like Nikto.
fn shannon_entropy(content: &[u8]) -> f64 {
    const MAX: usize = 16384;
    let sample: Vec<u8> = if content.len() > MAX {
        let chunk = MAX / 3;
        let mid = (content.len() - chunk) / 2;
        let mut s = Vec::with_capacity(chunk * 3);
        s.extend_from_slice(&content[..chunk]);
        s.extend_from_slice(&content[mid..mid + chunk]);
        s.extend_from_slice(&content[content.len() - chunk..]);
        s
    } else {
        content.to_vec()
    };
    if sample.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for b in &sample {
        freq[*b as usize] += 1;
    }
    let len = sample.len() as f64;
    let mut entropy = 0.0;
    for count in freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

// ---------------------------------------------------------------------------
// nikto_optionsbleed.plugin — 740002
// ---------------------------------------------------------------------------

async fn optionsbleed(ctx: &Ctx<'_>) -> Vec<Item> {
    for _ in 0..50 {
        let Some(resp) = ctx.request("OPTIONS", "/", &[], "").await else {
            break;
        };
        let allow = resp.header("allow").unwrap_or("");
        if allow.is_empty() {
            break;
        }
        if allow_is_bleeding(allow) {
            return vec![Item::new(
                "740002",
                "OPTIONS",
                "/",
                format!("/: Potential OPTIONSBLEED vulnerability detected. Allow header: {allow}"),
                "CVE-2017-9798",
            )];
        }
    }
    Vec::new()
}

/// `Allow` should only contain capitals, commas and spaces, with no empty
/// entries. Anything else suggests uninitialised server memory.
fn allow_is_bleeding(allow: &str) -> bool {
    allow
        .chars()
        .any(|c| !(c.is_ascii_uppercase() || c == ',' || c == ' '))
        || allow.contains(",,")
}

// ---------------------------------------------------------------------------
// nikto_ms10_070.plugin — 999959
// ---------------------------------------------------------------------------

const MS10_070_REF: &str = "https://web.archive.org/web/20170710094016/http://blog.gdssecurity.com/labs/2010/9/14/automated-padding-oracle-attacks-with-padbuster.html";

fn ms10_070(root: &Response) -> Vec<Item> {
    const PATTERN: &str = r#"(?i)\.axd\?d=([^?;&\s"']+)"#;
    let Ok(re) = Regex::new(PATTERN) else {
        return Vec::new();
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for caps in re.captures_iter(&root.body) {
        let Some(raw) = caps.get(1) else { continue };
        let raw = raw.as_str();
        let key = raw.to_string();
        if !seen.insert(key) {
            continue;
        }
        let Some(payload) = ms10_070_decode(raw) else {
            continue;
        };
        if payload.len() % 8 == 0 {
            return vec![Item::new(
                "999959",
                "GET",
                "/",
                "Server may be vulnerable to MS10-070 (based on numeric calculation) and thus may allow a cryptographic padding oracle. This vulnerability must be manually validated.".to_string(),
                MS10_070_REF,
            )];
        }
    }
    Vec::new()
}

/// Transform a WebResource.axd `d` parameter the way the Perl plugin does:
/// url-safe chars to standard base64, last character is the padding count.
fn ms10_070_decode(raw: &str) -> Option<Vec<u8>> {
    let mut s = raw.replace('-', "+").replace('_', "/");
    if s.is_empty() {
        return None;
    }
    let last = s.pop()?;
    let count = last.to_digit(10)? as usize;
    s.push_str(&"=".repeat(count));
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .ok()
        .or_else(|| {
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(s.trim_end_matches('=').as_bytes())
                .ok()
        })
}

// ---------------------------------------------------------------------------
// nikto_siebel.plugin — 999900..999903
// ---------------------------------------------------------------------------

const SIEBEL_APPS: &[&str] = &[
    "emarketing",
    "ecustomer",
    "pmmanager",
    "sales",
    "marketing",
    "wpeserv",
    "salesce",
    "econsumerpharma",
    "emedia",
    "epublicsector",
    "eaf",
    "echannelcme",
    "epharmace",
    "siaservicece",
    "finseenenrollment",
    "ecustomercme",
    "loyalty",
    "erm",
    "etraining",
    "esales",
    "callcenter",
    "wpsales",
    "eai",
    "smc",
    "eprofessionalpharma",
    "eenergy",
    "pseservice",
    "sismarketing",
    "econsumer",
    "medicalce",
    "epharma",
    "fins",
    "finesales",
    "finscustomer",
    "htim",
    "loyaltyscw",
    "ermadmin",
    "eevents",
    "eauctionswexml",
    "cra",
    "wpserv",
    "eai_anon",
    "edealer",
    "esitesclinical",
    "eautomotive",
    "econsumersector",
    "echannelaf",
    "eEnergyOilGasChemicals",
    "cgce",
    "eclinical",
    "finsconsole",
    "finsebanking",
    "finssalespam",
    "htimpim",
    "eloyalty",
    "ememb",
    "pimportal",
    "eservice",
    "service",
    "wppm",
    "servicece",
    "edealerscw",
    "ecommunications",
    "ehospitality",
    "eretail",
    "echannelcg",
    "eCommunicationsWireless",
    "siasalesce",
    "emedical",
    "finsechannel",
    "finsebrokerage",
    "esalescme",
];

const SIEBEL_LANGS: &[&str] = &[
    "enu", "euq", "cht", "dan", "fin", "deu", "hun", "kor", "ptb", "sky", "sve", "pse", "cat",
    "shl", "nld", "fra", "ell", "ita", "nor", "ptg", "slv", "tha", "psl", "chs", "csy", "frc",
    "heb", "jpn", "plk", "rus", "esn", "trk",
];

const SIEBEL_PAGES: &[&str] = &[
    "About_Siebel.htm",
    "files/",
    "images/",
    "help/",
    "siebstarthelp.htm",
    "siebindex.htm",
];

async fn siebel(ctx: &Ctx<'_>, sel: &PluginSelection) -> Vec<Item> {
    let mut items = Vec::new();
    let mut application = sel
        .param("siebel", "application")
        .map(normalize_siebel_app)
        .unwrap_or_default();

    if application.is_empty() && sel.param("siebel", "enumerate").is_some() {
        if let Some((found, item)) = siebel_enumerate(ctx).await {
            application = found;
            items.push(item);
        }
    }

    let path = format!("{application}/base.txt");
    if let Some(resp) = ctx.get(&path).await {
        if resp.status == 200 && !ctx.soft_404(&resp) {
            let siebelver = chomp(&perl_sub(&resp.body, r"([ \t]*)([0-9.]*)( .*\n.*)", "$2"));
            let appver = chomp(&perl_sub(&resp.body, r"(.*\[)(.*)(\].*\n.*)", "$2"));
            let hotfix = chomp(&perl_sub(&resp.body, r"(.*\n)(.*HOTFIX )(.*)", "$3"));
            items.push(Item::new(
                "999901",
                "GET",
                &path,
                format!(
                    "{path}: Siebel version {siebelver} found application version {appver} and applied hotfixes are {hotfix}"
                ),
                "https://www.oracle.com/applications/siebel/",
            ));
        }
    }

    let stats = format!("{application}/_stats.swe");
    if let Some(resp) = ctx.get(&stats).await {
        if resp.status == 200 && !ctx.soft_404(&resp) {
            items.push(Item::new(
                "999902",
                "GET",
                &stats,
                format!("{stats}: Siebel stats page found"),
                "https://docs.oracle.com/cd/E14004_01/books/SysDiag/SysDiagSWSEstats7.html",
            ));
        }
    }

    for page in SIEBEL_PAGES {
        let path = format!("{application}/{page}");
        if let Some(resp) = ctx.get(&path).await {
            if resp.status == 200 && !ctx.soft_404(&resp) {
                items.push(Item::new(
                    "999903",
                    "GET",
                    &path,
                    format!("{path}: Siebel default file found"),
                    "",
                ));
            }
        }
    }
    items
}

fn normalize_siebel_app(app: &str) -> String {
    let app = app.trim();
    if app.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    if !app.starts_with('/') {
        out.push('/');
    }
    out.push_str(app.trim_end_matches('/'));
    out
}

async fn siebel_enumerate(ctx: &Ctx<'_>) -> Option<(String, Item)> {
    let mut probes = 0usize;
    for lang in SIEBEL_LANGS {
        for app in SIEBEL_APPS {
            if probes >= MAX_SIEBEL_PROBES {
                return None;
            }
            probes += 1;
            let appname = format!("{app}_{lang}");
            let startname = format!("{appname}/start.swe");
            let Some(resp) = ctx.get(&startname).await else {
                continue;
            };
            if resp.status == 200 {
                let item = Item::new(
                    "999900",
                    "GET",
                    &startname,
                    format!("{startname}: Enumerated Siebel application: {appname}"),
                    "",
                );
                return Some((format!("/{appname}"), item));
            }
        }
    }
    None
}

fn chomp(s: &str) -> String {
    s.strip_suffix('\n').unwrap_or(s).to_string()
}

/// Run one Perl-style `s/pattern/replacement/` (first match only).
fn perl_sub(hay: &str, pattern: &str, replacement: &str) -> String {
    match Regex::new(pattern) {
        Ok(re) => re.replace(hay, replacement).into_owned(),
        Err(_) => hay.to_string(),
    }
}

// ---------------------------------------------------------------------------
// nikto_negotiate.plugin — 999965
// ---------------------------------------------------------------------------

async fn negotiate(ctx: &Ctx<'_>) -> Vec<Item> {
    let headers = headers_without(
        ctx,
        &["accept"],
        &[("accept", "application/whatever; q=1.0")],
    );
    let Some(resp) = ctx.client.fetch("GET", "/index", &headers, "").await.ok() else {
        return Vec::new();
    };

    // Real MultiViews responses are 300/406; allow any 2xx/3xx as well.
    let ok = (200..400).contains(&resp.status) || resp.status == 406;
    if !ok {
        return Vec::new();
    }
    let Some(raw) = resp.header("alternates") else {
        return Vec::new();
    };
    if raw.is_empty() {
        return Vec::new();
    }
    let Ok(re) = Regex::new(r#"\{\s*"([^"]+)""#) else {
        return Vec::new();
    };
    if !re.is_match(raw) {
        return Vec::new();
    }

    let mut alts = Vec::new();
    let mut truncated = false;
    for caps in re.captures_iter(raw) {
        let Some(alt) = caps.get(1) else { continue };
        let alt = alt.as_str();
        if alt.is_empty() || alt.to_ascii_lowercase().starts_with("http_") {
            continue;
        }
        let alt = sanitize_alt(alt, 128);
        if alt.is_empty() {
            continue;
        }
        if alts.len() >= 20 {
            truncated = true;
            break;
        }
        alts.push(alt);
    }
    if alts.is_empty() {
        return Vec::new();
    }

    let mut message = format!(
        "/index: Apache mod_negotiation is enabled with MultiViews, which allows attackers to easily brute force file names. The following alternatives for 'index' were found: {}",
        alts.join(", ")
    );
    if truncated {
        message.push_str(", ...");
    }
    vec![Item::new(
        "999965",
        "GET",
        "/index",
        message,
        "https://exchange.xforce.ibmcloud.com/vulnerabilities/8275",
    )]
}

fn sanitize_alt(s: &str, max_len: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_ascii_control() && *c != '\u{7f}')
        .collect();
    cleaned.chars().take(max_len).collect()
}

// ---------------------------------------------------------------------------
// nikto_apacheusers.plugin — 999999, 000478, 000479
// ---------------------------------------------------------------------------

/// Small built-in dictionary for the "dictionary" half of the plugin. Nikto
/// reads a user-supplied file; rnikto has no dictionary option, so this keeps
/// the same message and code with a bounded probe set.
const APACHE_USERS: &[&str] = &[
    "admin",
    "webmaster",
    "www",
    "www-data",
    "nobody",
    "root",
    "apache",
    "test",
    "user",
    "guest",
    "ftp",
    "mysql",
    "oracle",
    "postgres",
    "info",
    "support",
    "sales",
    "sysadmin",
    "web",
    "wwwrun",
];

async fn apacheusers(ctx: &Ctx<'_>) -> Vec<Item> {
    // The plugin is only meaningful when the scanner found candidate CGI
    // directories (Nikto's -C / @CGIDIRS gate).
    if ctx.cgidirs.trim().is_empty() {
        return Vec::new();
    }

    let Some(known) = ctx.get("/~bin").await else {
        return Vec::new();
    };
    if !contains_ci(&known.body, "forbidden") {
        return Vec::new();
    }
    let probe_user = format!("rnikto{}", random_token(8));
    let Some(probe) = ctx.get(&format!("/~{probe_user}")).await else {
        return Vec::new();
    };
    if contains_ci(&probe.body, "forbidden") {
        return Vec::new();
    }

    let mut items = vec![Item::new(
        "999999",
        "GET",
        "/~bin",
        "/~bin: Enumeration of users is possible by requesting ~username (responds with 'Forbidden' for users and 'not found' for non-existent users).".to_string(),
        "CVE-2001-1013",
    )];

    let mut found = Vec::new();
    for user in APACHE_USERS {
        if apache_user_exists(ctx, user).await {
            found.push((*user).to_string());
        }
    }
    if !found.is_empty() {
        items.push(apache_users_item(&found, "000478"));
    }

    // Nikto's brute force walks every string up to 5 characters; one letter
    // keeps the same check (and the same code) with a bounded request count.
    let mut brute = Vec::new();
    for c in b'a'..=b'z' {
        let user = (c as char).to_string();
        if apache_user_exists(ctx, &user).await {
            brute.push(user);
        }
    }
    if !brute.is_empty() {
        items.push(apache_users_item(&brute, "000479"));
    }
    items
}

fn apache_users_item(users: &[String], id: &str) -> Item {
    Item::new(
        id,
        "HEAD",
        "/",
        format!(
            "Valid users found via Apache enumeration: {}",
            users.join(", ")
        ),
        "CVE-2001-1013",
    )
}

async fn apache_user_exists(ctx: &Ctx<'_>, user: &str) -> bool {
    matches!(
        ctx.request("HEAD", &format!("/~{user}"), &[], "")
            .await
            .map(|r| r.status),
        Some(200 | 301 | 302 | 403)
    )
}

// ---------------------------------------------------------------------------
// nikto_msgs.plugin — 000435, 801010, 980100
// ---------------------------------------------------------------------------

const MCAFEE_REF: &str =
    "https://www.mcafee.com/enterprise/en-us/downloads/trials/epo-mcafee-agent-deployment.html";

async fn msgs(ctx: &Ctx<'_>, root: &Response) -> Vec<Item> {
    let mut items = Vec::new();
    let banner = root.header("server").unwrap_or("");

    let epo = Regex::new(r"Agent-ListenServer-HttpSvr/1\.0\b")
        .map(|re| re.is_match(banner))
        .unwrap_or(false);
    if epo {
        if let Some(resp) = ctx.get("/_LOGFILENAME_").await {
            if resp.status == 200 {
                // Perl's `$` also matches before a trailing newline.
                let body = resp.body.strip_suffix('\n').unwrap_or(&resp.body);
                if body.contains("ComputerName") {
                    let name = perl_sub(
                        body,
                        r"(^.*<ComputerName>)([^<]+)(</ComputerName>.*$)",
                        "$2",
                    );
                    let epo_server = perl_sub(
                        body,
                        r"(^.*<ePOServerName>)([^<]+)(</ePOServerName>.*$)",
                        "$2",
                    );
                    items.push(Item::new(
                        "980100",
                        "GET",
                        "/_LOGFILENAME_",
                        format!(
                            "/_LOGFILENAME_: Web server is a McAfee ePO agent and showing the hostname as '{name}' and the ePO server(s) as '{epo_server}'."
                        ),
                        MCAFEE_REF,
                    ));
                } else {
                    items.push(Item::new(
                        "000435",
                        "GET",
                        "/_LOGFILENAME_",
                        "/_LOGFILENAME_: Web server is a McAfee ePO agent.".to_string(),
                        MCAFEE_REF,
                    ));
                }
            }
        }
    }

    if banner.to_ascii_lowercase().contains("compaqhttpserver") {
        if let Some(resp) = ctx.get("/cpqlogin.htm").await {
            if resp.status == 200 {
                let mut hostname = String::new();
                let mut ipaddrs = String::new();
                for line in resp.body.lines() {
                    if line.contains("System Management Homepage for ") {
                        hostname = perl_sub(
                            line,
                            r"(^.*System Management Homepage for )([a-zA-Z0-9]*)(</font>.*$)",
                            "$2",
                        );
                    }
                    if line.contains("new ObjectIpAddresses") {
                        let ip = perl_sub(
                            line,
                            r#"(^.*new ObjectIpAddresses\(")([\d\.]+)("\);.*$)"#,
                            "$2",
                        );
                        ipaddrs.push(' ');
                        ipaddrs.push_str(&ip);
                    }
                }
                items.push(Item::new(
                    "801010",
                    "GET",
                    "/cpqlogin.htm",
                    format!(
                        "/cpqlogin.htm: Web server is an HP WBEM agent and showing the hostname is {hostname} and the IP addresses are {ipaddrs}."
                    ),
                    "",
                ));
            }
        }
    }
    items
}

// ---------------------------------------------------------------------------
// nikto_headers.plugin edge cases — 000477, 999966, 999983, 999984,
// 999986, 999987, 999988, 999989
//
// 999100 (uncommon headers) is already emitted for every response by
// checks.rs, so it is deliberately not duplicated here.
// ---------------------------------------------------------------------------

fn etag_check(root: &Response) -> Vec<Item> {
    let Some(etag) = root.header("etag") else {
        return Vec::new();
    };
    if !etag.contains('-') {
        return Vec::new();
    }
    let cleaned = etag.replace('"', "");
    let fields: Vec<&str> = cleaned.split('-').collect();
    if fields.len() != 3 {
        return Vec::new();
    }
    let is_hex = fields
        .iter()
        .all(|f| !f.is_empty() && f.len() <= 14 && f.chars().all(|c| c.is_ascii_hexdigit()));
    let mut message = "/: Server may leak inodes via ETags, header found with file /".to_string();
    if is_hex {
        let (Ok(inode), Ok(size), Ok(mtime)) = (
            u64::from_str_radix(fields[0], 16),
            u64::from_str_radix(fields[1], 16),
            u64::from_str_radix(fields[2], 16),
        ) else {
            return Vec::new();
        };
        message.push_str(&format!(
            ", inode: {inode}, size: {size}, mtime: {}",
            format_localtime(mtime as i64)
        ));
    } else {
        message.push_str(&format!(
            ", inode: {}, size: {}, mtime: {}",
            fields[0], fields[1], fields[2]
        ));
    }
    vec![Item::new("999984", "GET", "/", message, "CVE-2003-1418")]
}

async fn headers_scan(ctx: &Ctx<'_>) -> Vec<Item> {
    let mut items = Vec::new();
    items.extend(translate_check(ctx).await);
    items.extend(iis_ip_headers(ctx).await);
    if let Some(item) = weblogic_location(ctx).await {
        items.push(item);
    }
    if ctx.ssl {
        if let Some(item) = breach_check(ctx).await {
            items.push(item);
        }
    }
    if let Some(item) = jetty_check(ctx).await {
        items.push(item);
    }
    items
}

/// 999983 — ASP source disclosure via `Translate: f`.
async fn translate_check(ctx: &Ctx<'_>) -> Vec<Item> {
    const PATHS: &[&str] = &[
        "/index.asp",
        "/njkk999.asp",
        "/index.aspx",
        "/jkl988.aspx",
        "/login.asp",
        "/login.aspx",
    ];
    for path in PATHS {
        let Some(first) = ctx.get(path).await else {
            continue;
        };
        if first.status != 200 {
            continue;
        }
        let headers = [("translate".to_string(), "f".to_string())];
        let translated = format!("{path}\\");
        let Some(second) = ctx.request("GET", &translated, &headers, "").await else {
            continue;
        };
        if second.status == 200 && (second.body.contains("<asp:") || second.body.contains("</asp:"))
        {
            return vec![Item::new(
                "999983",
                "GET",
                path,
                format!(
                    "{translated}: Host may be vulnerable to a source disclosure using the Translate: header"
                ),
                "CVE-2000-0778",
            )];
        }
    }
    Vec::new()
}

/// 999989 / 999988 / 999986 — internal-IP leakage on HTTP/1.0 requests.
/// reqwest only speaks HTTP/1.1; the same headers are still inspected.
async fn iis_ip_headers(ctx: &Ctx<'_>) -> Vec<Item> {
    const URIS: &[&str] = &[
        "/",
        "/images",
        "/Autodiscover/Autodiscover.xml",
        "/Autodiscover/",
        "/Microsoft-Server-ActiveSync",
        "/Microsoft-Server-ActiveSync/default.css",
        "/ECP",
        "/EWS",
        "/EWS/Exchange.asmx",
        "/Exchange",
        "/OWA",
        "/Microsoft-Server-ActiveSync/default.eas",
        "/Rpc",
        "/EWS/Services.wsdl",
        "/ecp",
        "/OAB",
        "/aspnet_client",
        "/PowerShell",
    ];
    let headers = headers_without(ctx, &["accept"], &[]);
    let mut items = Vec::new();
    let mut have_cl = false;
    let mut have_loc = false;
    let mut have_wa = false;

    for uri in URIS {
        let Some(resp) = ctx.client.fetch("GET", uri, &headers, "").await.ok() else {
            continue;
        };
        if !have_cl {
            if let Some(value) = resp.header("content-location") {
                if let Some(ip) = different_ip(value, &ctx.target.ip) {
                    have_cl = true;
                    items.push(Item::new(
                        "999989",
                        "GET",
                        uri,
                        format!(
                            "{uri}: IIS may reveal its internal or real IP in the Content-Location header via a request with HTTP/1.0. The value is \"{ip}\"."
                        ),
                        "CVE-2000-0649",
                    ));
                }
            }
        }
        if !have_loc {
            if let Some(value) = resp.header("location") {
                if let Some(ip) = different_ip(value, &ctx.target.ip) {
                    have_loc = true;
                    items.push(Item::new(
                        "999988",
                        "GET",
                        uri,
                        format!(
                            "{uri}: The web server may reveal its internal or real IP in the Location header via a request to with HTTP/1.0. The value is \"{ip}\"."
                        ),
                        "CVE-2000-0649",
                    ));
                }
            }
        }
        if !have_wa {
            if let Some(value) = resp.header("www-authenticate") {
                if let Some(ip) = different_ip(value, &ctx.target.ip) {
                    have_wa = true;
                    items.push(Item::new(
                        "999986",
                        "GET",
                        uri,
                        format!(
                            "{uri}: Microsoft Exchange Systems (CAS and OWA) may reveal the internal or real IP in the WWW-Authenticate header via a request to {uri} over HTTP/1.0. The value is \"{ip}\"."
                        ),
                        "CVE-2000-0649",
                    ));
                }
            }
        }
        if have_cl && have_loc && have_wa {
            break;
        }
    }
    items
}

/// 999987 — WebLogic leaking an address in Location for a relative request.
async fn weblogic_location(ctx: &Ctx<'_>) -> Option<Item> {
    let headers = headers_without(ctx, &["accept"], &[]);
    let resp = ctx.client.fetch("GET", ".", &headers, "").await.ok()?;
    let location = resp.header("location")?;
    let ip = first_ipv4(location)?;
    if ip == ctx.target.ip || ip == "127.0.0.1" {
        return None;
    }
    let reveal = if is_rfc1918(ip) {
        "an RFC-1918 IP address. "
    } else {
        "a different IP address in the Location header."
    };
    Some(Item::new(
        "999987",
        "GET",
        ".",
        format!(".: WebLogic may reveal {reveal}The IP is \"{ip}\"."),
        "https://web.archive.org/web/20080821223545/http://archives.neohapsis.com/archives/bugtraq/2003-04/0034.html",
    ))
}

/// 999966 — BREACH: compressed response over TLS.
async fn breach_check(ctx: &Ctx<'_>) -> Option<Item> {
    let headers = headers_without(ctx, &["accept"], &[("accept-encoding", "deflate, gzip")]);
    let resp = ctx.client.fetch("GET", "/", &headers, "").await.ok()?;
    let encoding = resp.header("content-encoding")?;
    let re = Regex::new(r"(?i)(deflate|gzip)").ok()?;
    let found = re.find(encoding)?;
    let encoding = found.as_str().to_ascii_lowercase();
    Some(Item::new(
        "999966",
        "GET",
        "/",
        format!(
            "/: The Content-Encoding header is set to \"{encoding}\" which may mean that the server is vulnerable to the BREACH attack."
        ),
        "http://breachattack.com/",
    ))
}

/// 000477 — Jetty CVE-2015-2080. The HTTP layer used by rnikto rejects the
/// 0x1f header value, so the probe is sent without it and can only match a
/// server that echoes the marker in the body.
async fn jetty_check(ctx: &Ctx<'_>) -> Option<Item> {
    let headers = headers_without(ctx, &["accept"], &[("nikto", "\u{1f}")]);
    let resp = ctx.client.fetch("GET", "/", &headers, "").await.ok()?;
    if resp.status == 400 && resp.body.to_ascii_lowercase().contains("x1f<<<") {
        Some(Item::new(
            "000477",
            "GET",
            ".",
            "/: Jetty > 9.2.3 and < 9.2.9 may reveal the contents of internal memory if illegal characters are passed.".to_string(),
            "CVE-2015-2080",
        ))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Base headers with the named ones removed, plus extra header overrides.
fn headers_without(ctx: &Ctx<'_>, drop: &[&str], extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = ctx
        .base_headers
        .iter()
        .filter(|(name, _)| !drop.iter().any(|d| d.eq_ignore_ascii_case(name)))
        .cloned()
        .collect();
    headers.extend(
        extra
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string())),
    );
    headers
}

fn contains_ci(hay: &str, needle_lower: &str) -> bool {
    hay.to_ascii_lowercase().contains(needle_lower)
}

fn different_ip<'a>(header: &'a str, target_ip: &str) -> Option<&'a str> {
    let ip = first_ipv4(header)?;
    if ip == target_ip {
        None
    } else {
        Some(ip)
    }
}

fn first_ipv4(s: &str) -> Option<&str> {
    let re = Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").ok()?;
    for m in re.find_iter(s) {
        let ip = m.as_str();
        if m.start() > 0 && s.as_bytes()[m.start() - 1].is_ascii_digit() {
            continue;
        }
        let valid = ip
            .split('.')
            .all(|part| part.parse::<u16>().map(|n| n <= 255).unwrap_or(false));
        if valid {
            return Some(ip);
        }
    }
    None
}

fn is_rfc1918(ip: &str) -> bool {
    let mut parts = ip.split('.');
    let a: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let b: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b))
}

/// Perl `scalar(localtime($epoch))`, computed in UTC (rnikto has no libc
/// binding for the local timezone).
fn format_localtime(epoch: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let weekday = (days + 4).rem_euclid(7) as usize;
    format!(
        "{} {} {:>2} {:02}:{:02}:{:02} {}",
        WEEKDAYS[weekday],
        MONTHS[(month - 1) as usize],
        day,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        year
    )
}

/// Howard Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (year + i64::from(month <= 2), month, day)
}

fn random_token(n: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugins_default_to_all() {
        for raw in [None, Some(""), Some("  ")] {
            let sel = PluginSelection::parse(raw);
            assert!(sel.enabled("springboot"));
            assert!(sel.enabled("headers"));
        }
    }

    #[test]
    fn positive_list_restricts() {
        let sel = PluginSelection::parse(Some("springboot"));
        assert!(sel.enabled("springboot"));
        assert!(!sel.enabled("headers"));
        assert!(!sel.enabled("sitefiles"));
    }

    #[test]
    fn negative_entries_win() {
        let sel = PluginSelection::parse(Some("springboot,-springboot"));
        assert!(!sel.enabled("springboot"));
        assert!(!sel.enabled("headers"));

        let sel = PluginSelection::parse(Some("+springboot;sitefiles"));
        assert!(sel.enabled("springboot"));
        assert!(sel.enabled("sitefiles"));
        assert!(!sel.enabled("negotiate"));
    }

    #[test]
    fn negative_only_disables_just_those() {
        let sel = PluginSelection::parse(Some("-headers"));
        assert!(!sel.enabled("headers"));
        assert!(sel.enabled("negotiate"));
    }

    #[test]
    fn macro_none_disables_everything() {
        let sel = PluginSelection::parse(Some("@@NONE"));
        assert!(!sel.enabled("headers"));
        assert!(!sel.enabled("springboot"));
    }

    #[test]
    fn parameters_are_parsed_outside_name() {
        let sel = PluginSelection::parse(Some("siebel(application:/eMarketing,enumerate)"));
        assert!(sel.enabled("siebel"));
        assert_eq!(sel.param("siebel", "application"), Some("/eMarketing"));
        assert_eq!(sel.param("siebel", "enumerate"), Some("1"));
    }

    #[test]
    fn sitefile_names_are_host_derived_and_whitelisted() {
        let names = sitefile_names("www.example.com", None, "10.0.0.1");
        assert!(names.contains(&"example.com".to_string()));
        assert!(names.contains(&"www_example_com".to_string()));
        assert!(names.contains(&"wwwexample".to_string()));
        assert!(names.contains(&"backup".to_string()));
        assert!(names.contains(&"10.0.0.1".to_string()));

        let names = sitefile_names("example.com", None, "10.0.0.1");
        assert!(names.contains(&"example_com".to_string()));

        let names = sitefile_names("bad!host", None, "10.0.0.1");
        assert!(names.iter().all(|n| !n.contains('!')));
    }

    #[test]
    fn strip_www_handles_numbered_prefix() {
        assert_eq!(strip_www("www.example.com"), Some("example.com"));
        assert_eq!(strip_www("www2.example.com"), Some("example.com"));
        assert_eq!(strip_www("example.com"), None);
        assert_eq!(strip_www("wwwfoo.com"), None);
    }

    #[test]
    fn etag_inode_message_is_formatted() {
        let mut headers = HashMap::new();
        headers.insert("etag".to_string(), "\"abc-123-def\"".to_string());
        let resp = Response {
            status: 200,
            headers,
            ..Default::default()
        };
        let items = etag_check(&resp);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "999984");
        assert_eq!(
            items[0].message,
            "/: Server may leak inodes via ETags, header found with file /, inode: 2748, size: 291, mtime: Thu Jan  1 00:59:27 1970"
        );
    }

    #[test]
    fn etag_with_two_fields_is_ignored() {
        let mut headers = HashMap::new();
        headers.insert("etag".to_string(), "\"abc-123\"".to_string());
        let resp = Response {
            status: 200,
            headers,
            ..Default::default()
        };
        assert!(etag_check(&resp).is_empty());
    }

    #[test]
    fn localtime_matches_perl_shape() {
        assert_eq!(format_localtime(0), "Thu Jan  1 00:00:00 1970");
        assert_eq!(format_localtime(1_714_564_800), "Wed May  1 12:00:00 2024");
    }

    #[test]
    fn ms10070_payload_decodes() {
        // base64("12345678") without padding plus the padding count digit.
        let raw = "MTIzNDU2Nzg1";
        let decoded = ms10_070_decode(raw).expect("decodes");
        assert_eq!(decoded, b"12345678");
        assert_eq!(decoded.len() % 8, 0);
        assert!(ms10_070_decode("no-digits-here").is_none());
    }

    #[test]
    fn optionsbleed_header_check() {
        assert!(!allow_is_bleeding("GET, POST, OPTIONS"));
        assert!(allow_is_bleeding("GET,,POST"));
        assert!(allow_is_bleeding("GET, POST\x00"));
        assert!(allow_is_bleeding("get, post"));
    }

    #[test]
    fn negotiate_alternates_are_sanitised() {
        let raw =
            "{ \"index.html\" 1.0 {type text/html} } { \"HTTP_ERROR\" } { \"index\\x01.php\" }";
        let re = Regex::new(r#"\{\s*"([^"]+)""#).expect("regex");
        let alts: Vec<String> = re
            .captures_iter(raw)
            .filter_map(|c| c.get(1))
            .map(|m| sanitize_alt(m.as_str(), 128))
            .filter(|a| !a.is_empty() && !a.to_ascii_lowercase().starts_with("http_"))
            .collect();
        assert_eq!(alts, vec!["index.html", "index\\x01.php"]);
    }

    #[test]
    fn actuator_links_are_made_relative() {
        assert_eq!(
            local_actuator_link(
                "http://example.com/actuator/health",
                "http",
                "example.com",
                80
            ),
            Some("/actuator/health".to_string())
        );
        assert_eq!(
            local_actuator_link("http://example.com:8080/env", "http", "example.com", 8080),
            Some("/env".to_string())
        );
        assert_eq!(
            local_actuator_link("http://other.example/actuator", "http", "example.com", 80),
            None
        );
    }

    #[test]
    fn siebel_version_regexes_match_perl() {
        let content =
            " 8.1.1.11 [SIA] build 1234\nApplication version: [SIA 8.1.1.11]\nHOTFIX 8.1.1.11\n";
        assert_eq!(
            chomp(&perl_sub(content, r"([ \t]*)([0-9.]*)( .*\n.*)", "$2")),
            "8.1.1.11\nHOTFIX 8.1.1.11"
        );
        assert_eq!(
            chomp(&perl_sub(content, r"(.*\[)(.*)(\].*\n.*)", "$2")),
            "SIA\nHOTFIX 8.1.1.11"
        );
        assert_eq!(
            chomp(&perl_sub(content, r"(.*\n)(.*HOTFIX )(.*)", "$3")),
            " 8.1.1.11 [SIA] build 1234\n8.1.1.11"
        );
    }

    #[test]
    fn file_type_detection() {
        let pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        assert_eq!(detect_file_type(pem, "/x.pem"), "pem");
        assert!(is_likely_real_file(pem, "/x.pem"));

        assert_eq!(
            detect_file_type(b"CREATE TABLE t (id int);\n", "/x.sql"),
            "sql"
        );
        assert_eq!(
            detect_file_type(b"<!DOCTYPE html><html><body>nope</body></html>", "/x.pem"),
            "html"
        );
        assert!(!is_likely_real_file(
            b"<!DOCTYPE html><html><body>not found</body></html>",
            "/x.pem"
        ));
        assert_eq!(detect_file_type(b"", "/x.pem"), "empty");
        assert_eq!(detect_file_type(b"just some text\n", "/x.bin"), "text");
    }

    #[test]
    fn first_ipv4_skips_target_and_invalid() {
        assert_eq!(first_ipv4("http://10.0.0.5/x"), Some("10.0.0.5"));
        assert_eq!(first_ipv4("nothing here"), None);
        assert_eq!(first_ipv4("999.1.2.3"), None);
        assert_eq!(different_ip("http://10.0.0.5/", "10.0.0.5"), None);
        assert_eq!(
            different_ip("http://10.0.0.6/", "10.0.0.5"),
            Some("10.0.0.6")
        );
    }
}
