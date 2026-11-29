//! Shared context handed to the optional plugin modules (ssl, auth, extra,
//! mutations). Keeping the plumbing here means a plugin only has to speak
//! HTTP through `Ctx` and push `Item`s.

use crate::db::Databases;
use crate::http::HttpClient;
use crate::model::Response;
use crate::scan::{Options, Target};
use std::path::Path;

pub struct Ctx<'a> {
    pub client: &'a HttpClient,
    pub base_headers: &'a [(String, String)],
    pub db: &'a Databases,
    pub db_dir: &'a Path,
    pub target: &'a Target,
    pub opts: &'a Options,
    pub ssl: bool,
    /// CGI directories discovered (or forced) for this scan, space separated.
    pub cgidirs: &'a str,
    /// Body returned by the random-path soft-404 probe, when the server
    /// answers 200 for missing paths.
    pub probe_body: Option<&'a str>,
}

impl<'a> Ctx<'a> {
    /// GET `uri` with the scan's base headers.
    pub async fn get(&self, uri: &str) -> Option<Response> {
        self.client
            .fetch("GET", uri, self.base_headers, "")
            .await
            .ok()
    }

    /// Any method, with extra headers appended after the base ones.
    pub async fn request(
        &self,
        method: &str,
        uri: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Option<Response> {
        let mut all = self.base_headers.to_vec();
        all.extend_from_slice(headers);
        self.client.fetch(method, uri, &all, body).await.ok()
    }

    /// True when this response is just the server's catch-all soft-404 page.
    pub fn soft_404(&self, resp: &Response) -> bool {
        self.probe_body.map(|p| p == resp.body).unwrap_or(false)
    }

    /// Status-only probe; returns the status code when the request completed.
    #[allow(dead_code)] // part of the plugin API; used by out-of-tree plugins
    pub async fn status(&self, uri: &str) -> Option<u16> {
        self.get(uri).await.map(|r| r.status)
    }

    /// Absolute URL for a finding message, matching Nikto's `http://host:port`
    /// style (the port is omitted when it is the scheme default).
    #[allow(dead_code)] // part of the plugin API
    pub fn url(&self, uri: &str) -> String {
        let default = if self.ssl { 443 } else { 80 };
        if self.target.port == default {
            format!("{}://{}{}", self.target.scheme, self.target.host, uri)
        } else {
            format!(
                "{}://{}:{}{}",
                self.target.scheme, self.target.host, self.target.port, uri
            )
        }
    }
}

/// Nikto `-Plugins` semantics: `+name`/bare `name` enables, `-name` disables.
/// Once any positive entry exists only the listed plugins run; negatives
/// always win regardless of order.
pub fn plugin_enabled(list: &Option<String>, name: &str) -> bool {
    let Some(raw) = list else { return true };
    let name = name.to_ascii_lowercase();
    let mut has_positive = false;
    let mut enabled = false;
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let (negated, bare) = match token.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, token.strip_prefix('+').unwrap_or(token)),
        };
        if bare.eq_ignore_ascii_case(&name) {
            if negated {
                return false;
            }
            enabled = true;
        }
        if !negated {
            has_positive = true;
        }
    }
    if has_positive {
        enabled
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::plugin_enabled;

    #[test]
    fn no_list_enables_everything() {
        assert!(plugin_enabled(&None, "ssl"));
    }

    #[test]
    fn negatives_win() {
        let list = Some("springboot,-ssl".to_string());
        assert!(plugin_enabled(&list, "springboot"));
        assert!(!plugin_enabled(&list, "ssl"));
    }

    #[test]
    fn positives_form_an_allowlist() {
        let list = Some("springboot,auth".to_string());
        assert!(plugin_enabled(&list, "auth"));
        assert!(!plugin_enabled(&list, "ssl"));
    }
}
