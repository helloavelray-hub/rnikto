use crate::model::Response;
use anyhow::{Context, Result};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_BODY: usize = 2 * 1024 * 1024;

pub struct HttpClient {
    inner: reqwest::Client,
    origin: String,
    count: Arc<AtomicUsize>,
    evasion: String,
}

impl HttpClient {
    pub fn new(
        scheme: &str,
        host: &str,
        port: u16,
        timeout: Duration,
        follow_redirects: bool,
        evasion: Option<&str>,
        proxy: Option<&str>,
    ) -> Result<Self> {
        let policy = if follow_redirects {
            reqwest::redirect::Policy::limited(10)
        } else {
            reqwest::redirect::Policy::none()
        };
        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(policy)
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(256)
            .http1_only();
        if let Some(url) = proxy {
            builder = builder.proxy(reqwest::Proxy::all(url)?);
        }
        let inner = builder.build()?;
        Ok(Self {
            inner,
            origin: format!("{scheme}://{host}:{port}"),
            count: Arc::new(AtomicUsize::new(0)),
            evasion: evasion.unwrap_or("").to_string(),
        })
    }

    fn url_for(&self, uri: &str) -> String {
        let path = if uri.starts_with('/') {
            uri.to_string()
        } else {
            format!("/{uri}")
        };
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
        self.count.fetch_add(1, Ordering::Relaxed);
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

        let mut req = self.inner.request(m, &url).headers(hm);
        if !body.is_empty() {
            req = req.body(body.to_string());
        }
        let resp = req.send().await.with_context(|| url.to_string())?;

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

        let bytes = resp.bytes().await.unwrap_or_default();
        let body = if bytes.len() > MAX_BODY {
            String::from_utf8_lossy(&bytes[..MAX_BODY]).into_owned()
        } else {
            String::from_utf8_lossy(&bytes).into_owned()
        };

        Ok(Response {
            status,
            headers: out_headers,
            cookies,
            set_cookies,
            body,
        })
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
}
