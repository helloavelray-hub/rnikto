use crate::model::Response;
use anyhow::{Context, Result};
use rand::seq::SliceRandom;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// Upper bound for a rate-limit interval. Absurdly low rates are clamped here
/// so `Duration::from_secs_f64` can never overflow.
const MAX_RATE_INTERVAL: Duration = Duration::from_secs(86_400 * 365);

/// Tunables for [`HttpClient::configured`].
///
/// `HttpConfig::default()` is a plain client: redirects off (Nikto's default),
/// no root prefix, no retries, no rate limit, no cookie jar and the caller's
/// own User-Agent headers.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub follow_redirects: bool,
    pub evasion: String,
    pub proxy: Option<String>,
    /// Prefix applied to every outbound path (Nikto `-root`).
    pub root: Option<String>,
    pub timeout: Duration,
    /// Retries for transport failures only; 0 disables retrying.
    pub retries: u32,
    /// Global ceiling on request starts per second.
    pub rate: Option<f64>,
    /// Persist `Set-Cookie` values for the lifetime of this client.
    pub cookie_jar: bool,
    /// When non-empty, one entry is chosen per request.
    pub random_ua: Vec<String>,
    /// Header replaced by `random_ua` (default `user-agent`).
    pub user_agent_header: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            follow_redirects: false,
            evasion: String::new(),
            proxy: None,
            root: None,
            timeout: Duration::from_secs(10),
            retries: 0,
            rate: None,
            cookie_jar: false,
            random_ua: Vec::new(),
            user_agent_header: None,
        }
    }
}

pub struct HttpClient {
    inner: reqwest::Client,
    origin: String,
    count: Arc<AtomicUsize>,
    evasion: String,
    root: Option<String>,
    retries: u32,
    random_ua: Vec<String>,
    ua_header: HeaderName,
    jar: Option<Arc<tokio::sync::Mutex<CookieJar>>>,
    limiter: RateLimiter,
}

impl HttpClient {
    /// Original constructor. Kept so existing call sites compile unchanged; it
    /// builds the equivalent [`HttpConfig`] and hands off to [`Self::configured`].
    #[allow(dead_code)] // retained for tests and external callers of the crate
    pub fn new(
        scheme: &str,
        host: &str,
        port: u16,
        timeout: Duration,
        follow_redirects: bool,
        evasion: Option<&str>,
        proxy: Option<&str>,
    ) -> Result<Self> {
        let cfg = HttpConfig {
            timeout,
            follow_redirects,
            evasion: evasion.unwrap_or("").to_string(),
            proxy: proxy.map(str::to_string),
            ..HttpConfig::default()
        };
        Self::configured(scheme, host, port, cfg)
    }

    pub fn configured(scheme: &str, host: &str, port: u16, cfg: HttpConfig) -> Result<Self> {
        let policy = if cfg.follow_redirects {
            reqwest::redirect::Policy::limited(10)
        } else {
            reqwest::redirect::Policy::none()
        };
        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(policy)
            .timeout(cfg.timeout)
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(256)
            .http1_only();
        if let Some(url) = cfg.proxy.as_deref() {
            builder = builder.proxy(reqwest::Proxy::all(url)?);
        }
        let inner = builder.build()?;
        let ua_header = cfg
            .user_agent_header
            .as_deref()
            .and_then(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
            .unwrap_or(reqwest::header::USER_AGENT);
        let jar = cfg
            .cookie_jar
            .then(|| Arc::new(tokio::sync::Mutex::new(CookieJar::default())));
        Ok(Self {
            inner,
            origin: format!("{scheme}://{host}:{port}"),
            count: Arc::new(AtomicUsize::new(0)),
            evasion: cfg.evasion,
            root: cfg.root,
            retries: cfg.retries,
            random_ua: cfg.random_ua,
            ua_header,
            jar,
            limiter: RateLimiter::new(cfg.rate),
        })
    }

    fn url_for(&self, uri: &str) -> String {
        let path = root_join(self.root.as_deref(), uri);
        let path = apply_evasion(&path, &self.evasion);
        format!("{}{}", self.origin, encode_path(&path))
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub async fn fetch(
        &self,
        method: &str,
        uri: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<Response> {
        let url = self.url_for(uri);
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
        let mut hm = HeaderMap::new();
        let mut has_content_type = false;
        for (k, v) in headers {
            let name = match HeaderName::from_bytes(k.as_bytes()) {
                Ok(n) => n,
                Err(_) => continue,
            };
            if name == reqwest::header::CONTENT_TYPE {
                has_content_type = true;
            }
            if let Ok(val) = HeaderValue::from_str(v) {
                hm.append(name, val);
            }
        }
        if !body.is_empty() && !has_content_type {
            hm.insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        }

        // A random UA replaces whatever the caller supplied under that header
        // name; other headers (including an explicit `cookie`) are untouched.
        if let Some(value) =
            pick_user_agent(&self.random_ua).and_then(|ua| HeaderValue::from_str(ua).ok())
        {
            hm.insert(self.ua_header.clone(), value);
        }

        // The jar only fills in `Cookie` when the caller did not set one.
        if let Some(jar) = &self.jar {
            if !hm.contains_key(reqwest::header::COOKIE) {
                if let Some(value) = jar
                    .lock()
                    .await
                    .header_value()
                    .and_then(|value| HeaderValue::from_str(&value).ok())
                {
                    hm.insert(reqwest::header::COOKIE, value);
                }
            }
        }

        let mut attempt: u32 = 0;
        loop {
            self.limiter.acquire().await;
            self.count.fetch_add(1, Ordering::Relaxed);
            let mut req = self.inner.request(m.clone(), &url).headers(hm.clone());
            if !body.is_empty() {
                req = req.body(body.to_string());
            }
            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    // `send` never reports HTTP status codes, only transport,
                    // build and redirect problems. Build/redirect failures are
                    // deterministic, so retrying them would just burn time.
                    if attempt >= self.retries || err.is_builder() || err.is_redirect() {
                        return Err(err).with_context(|| url.clone());
                    }
                    tokio::time::sleep(retry_backoff(attempt)).await;
                    attempt += 1;
                    continue;
                }
            };

            let status = resp.status().as_u16();
            let mut out_headers: HashMap<String, String> = HashMap::new();
            let mut cookies: HashMap<String, String> = HashMap::new();
            let mut set_cookies: Vec<String> = Vec::new();
            for (name, value) in resp.headers().iter() {
                let k = name.as_str().to_ascii_lowercase();
                let v = String::from_utf8_lossy(value.as_bytes()).into_owned();
                if k == "set-cookie" {
                    set_cookies.push(v.clone());
                    let pair = v.split(';').next().unwrap_or("");
                    if let Some((ck, cv)) = pair.split_once('=') {
                        cookies.insert(ck.trim().to_ascii_lowercase(), cv.trim().to_string());
                    }
                    continue;
                }
                out_headers
                    .entry(k)
                    .and_modify(|existing| {
                        existing.push_str(", ");
                        existing.push_str(&v);
                    })
                    .or_insert(v);
            }

            // Persist into this client's jar only. The lock is released before
            // the body is read so concurrent requests are not serialised.
            if let Some(jar) = &self.jar {
                let mut guard = jar.lock().await;
                for raw in &set_cookies {
                    if let Some((name, value)) = parse_set_cookie(raw) {
                        guard.store(name, value);
                    }
                }
            }

            let bytes = resp.bytes().await.unwrap_or_default();
            let body = if bytes.len() > MAX_BODY {
                String::from_utf8_lossy(&bytes[..MAX_BODY]).into_owned()
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            };

            return Ok(Response {
                status,
                headers: out_headers,
                cookies,
                set_cookies,
                body,
            });
        }
    }
}

/// Join a Nikto `-root` prefix to a request path without doubling the boundary
/// slash. `/app` + `/a` -> `/app/a`, `/app/` + `a` -> `/app/a`.
fn root_join(root: Option<&str>, path: &str) -> String {
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    match root.map(str::trim).map(|r| r.trim_matches('/')) {
        Some(root) if !root.is_empty() => format!("/{root}{path}"),
        _ => path,
    }
}

/// Split the `name=value` part off a `Set-Cookie` value. Attributes after the
/// first `;` and their values are discarded; nameless cookies are ignored.
fn parse_set_cookie(raw: &str) -> Option<(&str, &str)> {
    let pair = raw.split(';').next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((name, value.trim()))
}

/// Per-client cookie store. Insertion order is preserved so the generated
/// `Cookie` header is stable; storing an existing name updates it in place.
#[derive(Debug, Default)]
struct CookieJar {
    pairs: Vec<(String, String)>,
}

impl CookieJar {
    fn store(&mut self, name: &str, value: &str) {
        if let Some(existing) = self
            .pairs
            .iter_mut()
            .find(|(existing, _)| existing.as_str() == name)
        {
            existing.1 = value.to_string();
        } else {
            self.pairs.push((name.to_string(), value.to_string()));
        }
    }

    fn header_value(&self) -> Option<String> {
        if self.pairs.is_empty() {
            return None;
        }
        Some(
            self.pairs
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

fn pick_user_agent(agents: &[String]) -> Option<&str> {
    agents.choose(&mut rand::thread_rng()).map(String::as_str)
}

/// Backoff before retry number `attempt` (0-based): 100ms, 200ms, 400ms, ...
/// capped at 2s.
fn retry_backoff(attempt: u32) -> Duration {
    const BASE_MS: u64 = 100;
    const CAP: Duration = Duration::from_secs(2);
    let shift = attempt.min(5);
    Duration::from_millis(BASE_MS.saturating_mul(1u64 << shift)).min(CAP)
}

/// Fixed spacing between request starts for `rate` requests/second. Rates that
/// are missing, non-finite or non-positive disable limiting.
fn rate_interval(rate: Option<f64>) -> Option<Duration> {
    let rate = rate?;
    if !rate.is_finite() || rate <= 0.0 {
        return None;
    }
    let secs = (1.0 / rate).min(MAX_RATE_INTERVAL.as_secs_f64());
    Some(Duration::from_secs_f64(secs))
}

/// Token-bucket equivalent with a burst capacity of one: each reservation
/// claims the next free start slot, so N concurrent callers are spaced one
/// interval apart instead of waking together.
#[derive(Debug)]
struct RateState {
    interval: Duration,
    next: tokio::time::Instant,
}

impl RateState {
    fn schedule(&mut self, now: tokio::time::Instant) -> Duration {
        let start = self.next.max(now);
        self.next = start + self.interval;
        start.saturating_duration_since(now)
    }
}

#[derive(Debug)]
struct RateLimiter {
    state: Option<tokio::sync::Mutex<RateState>>,
}

impl RateLimiter {
    fn new(rate: Option<f64>) -> Self {
        let state = rate_interval(rate).map(|interval| {
            tokio::sync::Mutex::new(RateState {
                interval,
                next: tokio::time::Instant::now(),
            })
        });
        Self { state }
    }

    async fn acquire(&self) {
        let Some(state) = &self.state else { return };
        let delay = {
            let mut state = state.lock().await;
            state.schedule(tokio::time::Instant::now())
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

/// Percent-encode only the bytes that make a URL unparseable. Nikto sends
/// request paths verbatim, so over-encoding would change the test semantics.
fn encode_path(path: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(path.len() + 16);
    for b in path.bytes() {
        match b {
            b' ' | b'"' | b'<' | b'>' | b'`' | b'{' | b'}' | b'\\' | b'^' | b'|' | 0..=31 | 127 => {
                out.extend_from_slice(format!("%{b:02X}").as_bytes());
            }
            _ => out.push(b),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Nikto/whisker anti-IDS transforms (`-evasion`). The order matters and
/// mirrors `encode_anti_ids()` in LW2.pm: 4, 7, 2, 8, 1, 5, 3.
///
/// Modes 6, A and B (tab / CR / 0x0b as request separators) are not
/// representable through a normal HTTP client: they change the raw request
/// line, which reqwest cannot emit. They are accepted but ignored.
pub fn apply_evasion(path: &str, modes: &str) -> String {
    if modes.is_empty() {
        return path.to_string();
    }
    let m = modes.to_ascii_uppercase();
    let mut p = path.to_string();

    // 4 - prepend a long random segment, then climb back out of it.
    // ".." is sent percent-encoded so URL normalization cannot collapse it.
    if m.contains('4') {
        let junk = random_string(512);
        p = format!("/{junk}/%2e%2e{p}");
    }
    // 7 - random case.
    if m.contains('7') {
        p = random_case(&p);
    }
    // 2 - directory self-references (/./), encoded so they survive parsing.
    if m.contains('2') {
        p = p.replace('/', "/%2e/");
    }
    // 8 - Windows directory separator.
    if m.contains('8') {
        p = p.replace('/', "\\");
        if let Some(stripped) = p.strip_prefix('\\') {
            p = format!("/{}", stripped.trim_start_matches('\\'));
        }
    }
    // 1 - random percent-encoding of path bytes.
    if m.contains('1') {
        p = random_hex_encode(&p);
    }
    // 5 - fake parameter.
    if m.contains('5') {
        p = format!(
            "/{}.html%3F{}=/%2e%2e{p}",
            random_string(8),
            random_string(8)
        );
    }
    // 3 - premature URL ending.
    if m.contains('3') {
        p = format!(
            "/%20HTTP/1.1%0d%0aAccept%3a%20{}/%2e%2e/%2e%2e{p}",
            random_string(8)
        );
    }
    p
}

fn random_string(n: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn random_case(path: &str) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    path.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() && rng.gen_bool(0.5) {
                if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            } else {
                c
            }
        })
        .collect()
}

fn random_hex_encode(path: &str) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(path.len() + 24);
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() && rng.gen_bool(0.3) {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn evasion_is_identity_when_disabled() {
        assert_eq!(apply_evasion("/admin/", ""), "/admin/");
    }

    #[test]
    fn mode_two_keeps_dot_segments_encoded() {
        let out = apply_evasion("/a/b", "2");
        assert_eq!(out, "/%2e/a/%2e/b");
        assert!(!out.contains("/./"));
    }

    #[test]
    fn mode_four_prepends_junk() {
        let out = apply_evasion("/x", "4");
        assert!(out.starts_with('/'));
        assert!(out.contains("/%2e%2e/x"));
        assert!(out.len() > 512);
    }

    #[test]
    fn mode_five_and_three_wrap_the_path() {
        assert!(apply_evasion("/x", "5").contains("%3F"));
        assert!(apply_evasion("/x", "3").contains("%20HTTP/1.1%0d%0a"));
    }

    #[test]
    fn mode_one_encodes_at_least_something_usually() {
        // 30% per byte: over 200 bytes the chance of zero encodings is nil.
        let out = apply_evasion(
            &"/".to_string()
                .chars()
                .chain("abcdefghij".repeat(20).chars())
                .collect::<String>(),
            "1",
        );
        assert!(out.contains('%'));
    }

    #[test]
    fn root_prefixes_paths_without_double_slashes() {
        assert_eq!(root_join(Some("/app"), "/a"), "/app/a");
        assert_eq!(root_join(Some("/app/"), "/a"), "/app/a");
        assert_eq!(root_join(Some("app"), "a"), "/app/a");
        assert_eq!(root_join(Some("  /app//  "), "/a"), "/app/a");
        assert_eq!(root_join(Some("/app"), "/"), "/app/");
        assert_eq!(root_join(Some("/app"), ""), "/app/");
        assert!(!root_join(Some("/app/"), "/a").contains("//"));
    }

    #[test]
    fn root_is_identity_when_absent_or_empty() {
        assert_eq!(root_join(None, "/a"), "/a");
        assert_eq!(root_join(Some(""), "/a"), "/a");
        assert_eq!(root_join(Some("/"), "/a"), "/a");
        assert_eq!(root_join(Some("  "), "a"), "/a");
    }

    #[test]
    fn set_cookie_pair_stops_at_first_semicolon() {
        assert_eq!(
            parse_set_cookie("sid=abc; Path=/; HttpOnly"),
            Some(("sid", "abc"))
        );
        assert_eq!(
            parse_set_cookie(" spaced = value ; Expires=Wed"),
            Some(("spaced", "value"))
        );
        assert_eq!(parse_set_cookie("empty="), Some(("empty", "")));
        assert_eq!(parse_set_cookie("flag; Path=/"), None);
        assert_eq!(parse_set_cookie("=orphan"), None);
        assert_eq!(parse_set_cookie(""), None);
    }

    #[test]
    fn cookie_jar_merges_by_name_and_keeps_insertion_order() {
        let mut jar = CookieJar::default();
        assert_eq!(jar.header_value(), None);
        for raw in ["a=1; Path=/", "b=2; HttpOnly", "a=3"] {
            let (name, value) = parse_set_cookie(raw).unwrap();
            jar.store(name, value);
        }
        assert_eq!(jar.header_value().as_deref(), Some("a=3; b=2"));
        assert_eq!(jar.pairs.len(), 2);
    }

    #[test]
    fn cookie_jar_is_case_sensitive_per_cookie_name() {
        let mut jar = CookieJar::default();
        jar.store("SID", "1");
        jar.store("sid", "2");
        assert_eq!(jar.header_value().as_deref(), Some("SID=1; sid=2"));
    }

    #[test]
    fn rate_interval_maps_rate_to_spacing() {
        assert_eq!(rate_interval(Some(10.0)), Some(Duration::from_millis(100)));
        assert_eq!(rate_interval(Some(4.0)), Some(Duration::from_millis(250)));
        assert_eq!(rate_interval(Some(1.0)), Some(Duration::from_secs(1)));
        assert_eq!(rate_interval(None), None);
        assert_eq!(rate_interval(Some(0.0)), None);
        assert_eq!(rate_interval(Some(-3.0)), None);
        assert_eq!(rate_interval(Some(f64::NAN)), None);
        assert_eq!(rate_interval(Some(f64::INFINITY)), None);
    }

    #[test]
    fn rate_interval_clamps_absurdly_slow_rates() {
        let interval = rate_interval(Some(1e-300)).unwrap();
        assert_eq!(interval, MAX_RATE_INTERVAL);
    }

    #[test]
    fn rate_budget_spaces_queued_starts_one_interval_apart() {
        let now = tokio::time::Instant::now();
        let mut state = RateState {
            interval: Duration::from_millis(100),
            next: now,
        };
        assert_eq!(state.schedule(now), Duration::ZERO);
        assert_eq!(state.schedule(now), Duration::from_millis(100));
        assert_eq!(state.schedule(now), Duration::from_millis(200));
        assert_eq!(state.schedule(now), Duration::from_millis(300));

        // After an idle gap the bucket is full again: one immediate start,
        // then the usual one-per-interval spacing.
        let later = now + Duration::from_secs(5);
        assert_eq!(state.schedule(later), Duration::ZERO);
        assert_eq!(state.schedule(later), Duration::from_millis(100));
    }

    #[test]
    fn user_agents_are_picked_only_from_the_configured_list() {
        assert_eq!(pick_user_agent(&[]), None);

        let single = vec!["rnikto/1.0".to_string()];
        assert_eq!(pick_user_agent(&single), Some("rnikto/1.0"));

        let many = vec![
            "Mozilla/5.0 (a)".to_string(),
            "Mozilla/5.0 (b)".to_string(),
            "curl/8".to_string(),
        ];
        for _ in 0..200 {
            let chosen = pick_user_agent(&many).unwrap();
            assert!(many.iter().any(|ua| ua == chosen));
        }
    }

    #[test]
    fn retry_backoff_doubles_then_caps() {
        assert_eq!(retry_backoff(0), Duration::from_millis(100));
        assert_eq!(retry_backoff(1), Duration::from_millis(200));
        assert_eq!(retry_backoff(2), Duration::from_millis(400));
        assert_eq!(retry_backoff(3), Duration::from_millis(800));
        assert_eq!(retry_backoff(4), Duration::from_millis(1600));
        assert_eq!(retry_backoff(5), Duration::from_secs(2));
        assert_eq!(retry_backoff(u32::MAX), Duration::from_secs(2));
    }
}
