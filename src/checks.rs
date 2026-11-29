use crate::db::Databases;
use crate::http::HttpClient;
use crate::model::{Item, Response};
use md5::{Digest, Md5};
use regex::Regex;
use std::collections::{HashMap, HashSet};

const MDN_COOKIES: &str = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies";

/// Checks Nikto runs against every response (postfetch hooks). Compiled once
/// and shared by all in-flight requests.
pub struct Checks {
    content: Vec<(Regex, String, String, String)>, // regex, id, refs, message
    headers_common: HashSet<String>,
    favicons: HashMap<String, (String, String)>,
    ip_re: Regex,
}

fn is_private(ip: &str) -> bool {
    let parts: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    parts[0] == 10
        || (parts[0] == 172 && (16..=31).contains(&parts[1]))
        || (parts[0] == 192 && parts[1] == 168)
}

fn is_loopback(ip: &str) -> bool {
    ip.starts_with("127.") || ip == "0.0.0.0"
}

impl Checks {
    pub fn new(db: &Databases) -> Self {
        let mut content = Vec::new();
        for cs in &db.content_search {
            if let Ok(re) = Regex::new(&cs.pattern) {
                content.push((re, cs.id.clone(), cs.references.clone(), cs.message.clone()));
            }
        }
        Self {
            content,
            headers_common: db.headers_common.clone(),
            favicons: db.favicons.clone(),
            ip_re: Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap(),
        }
    }

    /// Everything Nikto's postfetch hooks would report for one response.
    pub fn response_items(
        &self,
        resp: &Response,
        uri: &str,
        ssl: bool,
        target_ip: &str,
    ) -> Vec<Item> {
        let mut items = Vec::new();
        self.cookie_items(resp, uri, ssl, target_ip, &mut items);
        self.content_items(resp, uri, &mut items);
        self.header_items(resp, uri, ssl, target_ip, &mut items);
        items
    }

    fn cookie_items(
        &self,
        resp: &Response,
        uri: &str,
        ssl: bool,
        target_ip: &str,
        items: &mut Vec<Item>,
    ) {
        for raw in &resp.set_cookies {
            let Some((name, _)) = raw.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() || name.starts_with(';') {
                continue;
            }
            let mut attrs = HashSet::new();
            for part in raw.split(';').skip(1) {
                let a = part.trim().to_ascii_lowercase();
                attrs.insert(a);
            }
            let has = |a: &str| attrs.iter().any(|x| x == a);

            if ssl && !has("secure") {
                items.push(Item::new(
                    "999961",
                    "GET",
                    uri,
                    format!("{uri}: Cookie {name} created without the secure flag"),
                    MDN_COOKIES,
                ));
            }
            if !has("httponly") {
                items.push(Item::new(
                    "000029",
                    "GET",
                    uri,
                    format!("{uri}: Cookie {name} created without the httponly flag"),
                    MDN_COOKIES,
                ));
            }

            for m in self.ip_re.find_iter(raw) {
                let ip = m.as_str();
                let parts: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
                if parts.len() != 4 || parts.iter().any(|p| *p > 255) {
                    continue;
                }
                if is_loopback(ip) || ip == target_ip {
                    continue;
                }
                if ip == "1.0.1.1" && name.eq_ignore_ascii_case("__cf_bm") {
                    continue;
                }
                let prefix = if is_private(ip) { "RFC-1918 " } else { "" };
                items.push(Item::new(
                    "999991",
                    "GET",
                    uri,
                    format!(
                        "{uri}: {prefix}IP address found in the '{name}' cookie. The IP is \"{ip}\"."
                    ),
                    "",
                ));
            }
        }
    }

    fn content_items(&self, resp: &Response, uri: &str, items: &mut Vec<Item>) {
        if resp.body.is_empty() {
            return;
        }
        let file = uri.split('?').next().unwrap_or(uri);
        for (re, id, refs, message) in &self.content {
            if let Some(caps) = re.captures(&resp.body) {
                let mut msg = message.clone();
                for i in (1..=9).rev() {
                    if let Some(m) = caps.get(i) {
                        msg = msg.replace(&format!("${i}"), m.as_str());
                    }
                }
                items.push(Item::new(id, "GET", file, format!("{file}: {msg}"), refs));
            }
        }
    }

    fn header_items(
        &self,
        resp: &Response,
        uri: &str,
        ssl: bool,
        target_ip: &str,
        items: &mut Vec<Item>,
    ) {
        const SKIP: &[&str] = &[
            "whisker",
            "date",
            "content-type",
            "content-length",
            "connection",
            "x-mod-pagespeed",
            "x-page-speed",
            "set-cookie",
        ];

        for (name, value) in &resp.headers {
            if SKIP.contains(&name.as_str()) || self.headers_common.contains(name) {
                continue;
            }
            items.push(Item::new(
                "999100",
                "GET",
                uri,
                format!("{uri}: Uncommon header(s) '{name}' found, with contents: {value}"),
                "",
            ));
        }

        if let Some(v) = resp.headers.get("link") {
            items.push(Item::new(
                "000427",
                "GET",
                uri,
                format!("{uri}: Link header(s) found with value(s): {v}"),
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Link",
            ));
        }

        if let Some(v) = resp.headers.get("x-clacks-overhead") {
            items.push(Item::new(
                "999104",
                "GET",
                uri,
                format!(
                    "{uri}: There appears to be Clacks Overhead on the server and the message is: {v}"
                ),
                "https://xclacksoverhead.org/home/about",
            ));
        }

        if let Some(v) = resp.headers.get("report-uri") {
            items.push(Item::new(
                "000433",
                "GET",
                uri,
                format!("{uri}: A CSP report-uri header was found. The URL is: {v}"),
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/report-uri",
            ));
        }

        if let Some(v) = resp.headers.get("report-to") {
            items.push(Item::new(
                "999945",
                "GET",
                uri,
                format!("{uri}: A CSP report-to header was found with the following URLs: {v}"),
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/report-to",
            ));
        }

        for (name, value) in &resp.headers {
            for m in self.ip_re.find_iter(value) {
                let ip = m.as_str();
                let parts: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
                if parts.len() != 4 || parts.iter().any(|p| *p > 255) {
                    continue;
                }
                if is_loopback(ip) || ip == target_ip {
                    continue;
                }
                let prefix = if is_private(ip) { "RFC-1918 " } else { "" };
                items.push(Item::new(
                    "999979",
                    "GET",
                    uri,
                    format!("{uri}: {prefix}IP address found in the '{name}' header. The IP is \"{ip}\"."),
                    "https://portswigger.net/kb/issues/00600300_private-ip-addresses-disclosed",
                ));
            }
        }

        if let Some(v) = resp.headers.get("alt-svc") {
            let lower = v.to_ascii_lowercase();
            let (proto, note) = if lower.contains("h3") {
                ("HTTP/3", " Nikto cannot test HTTP/3 over QUIC.")
            } else if lower.contains("h2c") {
                ("HTTP/2 over TCP", " Unencrypted.")
            } else if lower.contains("h2") {
                ("HTTP/2 over TLS", "")
            } else {
                ("an unknown protocol", "")
            };
            let endpoint = v.split('"').nth(1).unwrap_or("");
            items.push(Item::new(
                "011799",
                "GET",
                uri,
                format!(
                    "{uri}: An alt-svc header was found which is advertising {proto}. The endpoint is: '{endpoint}'.{note}"
                ),
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/alt-svc",
            ));
        }

        if ssl {
            if let Some(v) = resp.headers.get("strict-transport-security") {
                let v_lower = v.to_ascii_lowercase().replace(' ', "");
                if v_lower.contains("max-age=0") && !v_lower.contains("max-age=00") {
                    items.push(Item::new(
                        "999971",
                        "GET",
                        uri,
                        format!("{uri}: The site uses TLS and the Strict-Transport-Security HTTP header is set with max-age=0, which effectively disables it."),
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
                    ));
                }
            }
        }
    }

    pub fn favicon_items(&self, icon: &str, body: &[u8]) -> Vec<Item> {
        let hash = format!("{:x}", Md5::digest(body));
        match self.favicons.get(&hash) {
            Some((id, desc)) => vec![Item::new(
                id,
                "GET",
                icon,
                format!("{icon}: identifies this app/server as: {desc}"),
                "https://en.wikipedia.org/wiki/Favicon",
            )],
            None => Vec::new(),
        }
    }
}

/// nikto_robots.plugin
pub async fn robots(
    client: &HttpClient,
    headers: &[(String, String)],
    soft404: Option<&str>,
) -> Vec<Item> {
    let mut items = Vec::new();
    let Ok(resp) = client.fetch("GET", "/robots.txt", headers, "").await else {
        return items;
    };
    if let Some(ct) = resp.headers.get("content-type") {
        let ct = ct.to_ascii_lowercase();
        if !ct.starts_with("text/") || ct.starts_with("text/html") {
            return items;
        }
    }
    if !(200..300).contains(&resp.status) {
        return items;
    }
    if let Some(p) = soft404 {
        if resp.body == p {
            return items;
        }
    }

    let mut count = 0usize;
    let mut has_non_root = true;
    let mut to_check: Vec<String> = Vec::new();
    for line in resp.body.lines() {
        let line = line.trim();
        if !line.to_ascii_lowercase().contains("allow") {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("allow") {
            has_non_root = false;
        }
        let body = match line.split_once(':') {
            Some((_, rest)) => rest,
            None => continue,
        };
        let mut path = body.split('#').next().unwrap_or("").trim().to_string();
        path = path.replace('\\', "");
        while path.contains("//") {
            path = path.replace("//", "/");
        }
        if path.is_empty() {
            continue;
        }
        if !path.contains('.') && !path.ends_with('/') {
            path.push('/');
        }
        let (realdir, realfile) = match path.rfind('/') {
            Some(i) => (&path[..=i], &path[i + 1..]),
            None => ("", path.as_str()),
        };
        count += 1;
        if !realdir.is_empty() && realdir != "/" {
            has_non_root = false;
        }
        if (realdir == "/" && realfile.is_empty()) || (realfile == "/" && realdir.is_empty()) {
            continue;
        }
        if path.contains('*') {
            continue;
        }
        let full = if path.starts_with('/') {
            path.clone()
        } else {
            format!("/{path}")
        };
        if !to_check.contains(&full) {
            to_check.push(full);
        }
    }

    for path in to_check {
        let Ok(r) = client.fetch("GET", &path, headers, "").await else {
            continue;
        };
        let soft = match soft404 {
            Some(p) => r.status == 200 && r.body == p,
            None => false,
        };
        if soft || r.status == 404 || r.status == 403 || r.status == 406 {
            continue;
        }
        if r.status == 301 || r.status == 302 {
            continue;
        }
        items.push(Item::new(
            "999997",
            "GET",
            "/robots.txt",
            format!(
                "/robots.txt: Entry '{path}' is returned a non-forbidden or redirect HTTP code ({})",
                r.status
            ),
            "https://portswigger.net/kb/issues/00600600_robots-txt-file",
        ));
    }

    if !has_non_root {
        let msg = if count == 1 {
            "/robots.txt: contains 1 entry which should be manually viewed.".to_string()
        } else if count > 1 {
            format!("/robots.txt: contains {count} entries which should be manually viewed.")
        } else {
            "/robots.txt: retrieved but it does not contain any Allow/Disallow entries..."
                .to_string()
        };
        items.push(Item::new(
            "999996",
            "GET",
            "/robots.txt",
            msg,
            "https://developer.mozilla.org/en-US/docs/Glossary/Robots.txt",
        ));
    }
    items
}

fn split_methods(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in raw.split(',') {
        let m = m.trim();
        if m.is_empty() {
            continue;
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(m)) {
            out.push(m.to_string());
        }
    }
    out
}

/// nikto_options.plugin
pub async fn options(
    client: &HttpClient,
    headers: &[(String, String)],
    db: &Databases,
) -> Vec<Item> {
    let mut items = Vec::new();
    let Ok(resp) = client.fetch("OPTIONS", "/", headers, "").await else {
        return items;
    };
    let allow = resp.headers.get("allow").cloned().unwrap_or_default();
    let public = resp.headers.get("public").cloned().unwrap_or_default();
    let dav_set = ["PROPPATCH", "SEARCH", "PROPFIND", "COPY", "LOCK", "UNLOCK"];

    let mut dav: Vec<String> = Vec::new();
    let mut eval = |methods: Vec<String>, kind: &str, items: &mut Vec<Item>| {
        for m in methods {
            let up = m.to_ascii_uppercase();
            if dav_set.contains(&up.as_str()) {
                if !dav.contains(&up) {
                    dav.push(up.clone());
                }
                continue;
            }
            for o in &db.opt_methods {
                if o.method.eq_ignore_ascii_case(&up) {
                    if o.id == "0" {
                        if !dav.contains(&up) {
                            dav.push(up.clone());
                        }
                    } else {
                        let _ = &o.references;
                        items.push(Item::new(
                            &o.id,
                            "OPTIONS",
                            "/",
                            o.message.replace("@TYPE@", kind),
                            "",
                        ));
                    }
                }
            }
        }
    };

    let allow_list = split_methods(&allow);
    if !allow_list.is_empty() {
        let joined = allow_list.join(", ");
        items.push(Item::new(
            "999990",
            "OPTIONS",
            "/",
            format!("OPTIONS: Allowed HTTP Methods: {joined} "),
            "",
        ));
        eval(allow_list, "Allow", &mut items);
    }
    let public_list = split_methods(&public);
    if !public_list.is_empty() {
        let joined = public_list.join(", ");
        items.push(Item::new(
            "999985",
            "OPTIONS",
            "/",
            format!("OPTIONS: Public HTTP Methods: {joined} "),
            "",
        ));
        eval(public_list, "Public", &mut items);
    }
    if !dav.is_empty() {
        dav.sort();
        items.push(Item::new(
            "999977",
            "OPTIONS",
            "/",
            format!(
                "OPTIONS: WebDAV enabled ({} listed as allowed)",
                dav.join(" ")
            ),
            "",
        ));
    }

    let junk = random_upper(8);
    if let Ok(r) = client.fetch(&junk, "/", headers, "").await {
        if r.status == 200 {
            items.push(Item::new(
                "999967",
                &junk,
                "/",
                "/: Web Server returns a valid response with junk HTTP methods which may cause false positives.".to_string(),
                "",
            ));
        }
    }

    if let Ok(r) = client.fetch("DEBUG", "/", headers, "").await {
        if r.status == 200 {
            items.push(Item::new(
                "999972",
                "DEBUG",
                "/",
                "/: DEBUG HTTP verb may show server debugging information.".to_string(),
                "https://docs.microsoft.com/en-us/visualstudio/debugger/how-to-enable-debugging-for-aspnet-applications?view=vs-2017",
            ));
        }
    }

    if let Ok(r) = client.fetch("PROPFIND", "/", headers, "").await {
        if r.status == 207 {
            if let Ok(re) = Regex::new(
                r"<a:href>https?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/[^<]*)?</a:href>",
            ) {
                if let Some(c) = re.captures(&r.body) {
                    if let Some(ip) = c.get(1) {
                        items.push(Item::new(
                            "999973",
                            "PROPFIND",
                            "/",
                            format!(
                                "/: PROPFIND HTTP verb may show the server's internal IP address: {}",
                                ip.as_str()
                            ),
                            "https://docs.microsoft.com/en-us/previous-versions/office/developer/exchange-server-2003/aa142960(v%3Dexchg.65)",
                        ));
                    }
                }
            }
        }
    }

    let trace_headers = vec![("trace-test".to_string(), "Nikto".to_string())];
    let mut all = headers.to_vec();
    all.extend(trace_headers);
    'outer: for method in ["TRACE", "TRACK"] {
        if let Ok(r) = client.fetch(method, "/", &all, "").await {
            if r.status == 200 && r.body.to_ascii_lowercase().contains("trace-test: nikto") {
                items.push(Item::new(
                    "000434",
                    method,
                    "/",
                    format!(
                        "/: HTTP {method} method is active and replies which suggests the host is vulnerable to XST"
                    ),
                    "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
                ));
                break 'outer;
            }
        }
    }
    items
}

fn random_upper(n: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// nikto_multiple_index.plugin
pub async fn multiple_index(
    client: &HttpClient,
    headers: &[(String, String)],
    db: &Databases,
) -> Vec<Item> {
    let mut found: Vec<(String, String)> = Vec::new();
    for index in &db.multiple_index {
        let path = format!("/{index}");
        if let Ok(r) = client.fetch("GET", &path, headers, "").await {
            if r.status == 200 {
                found.push((path, format!("{:x}", Md5::digest(r.body.as_bytes()))));
            }
        }
    }
    if found.len() <= 1 {
        return Vec::new();
    }
    let unique: HashSet<&String> = found.iter().map(|(_, h)| h).collect();
    if unique.len() <= 1 {
        return Vec::new();
    }
    let mut names: Vec<&String> = found.iter().map(|(p, _)| p).collect();
    names.sort();
    let suffix = if unique.len() < found.len() {
        "(may not all be unique)"
    } else {
        "(all unique)"
    };
    vec![Item::new(
        "740000",
        "GET",
        "/",
        format!(
            "Multiple index files found {suffix}: {}",
            names
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        "",
    )]
}

/// nikto_favicon.plugin
pub async fn favicon(
    client: &HttpClient,
    headers: &[(String, String)],
    checks: &Checks,
) -> Vec<Item> {
    let mut items = Vec::new();
    for ext in ["ico", "gif", "png"] {
        for dir in ["", "/favicons"] {
            let path = format!("{dir}/favicon.{ext}");
            if let Ok(r) = client.fetch("GET", &path, headers, "").await {
                if r.status == 200 && !r.body.is_empty() {
                    items.extend(checks.favicon_items(&path, r.body.as_bytes()));
                }
            }
        }
    }
    items
}

/// nikto_shellshock.plugin (default mode)
pub async fn shellshock(
    client: &HttpClient,
    base_headers: &[(String, String)],
    cgidirs: &str,
) -> Vec<Item> {
    let mut items = Vec::new();
    let mut headers = base_headers.to_vec();
    headers.retain(|(k, _)| k != "user-agent" && k != "referer");
    headers.push((
        "user-agent".to_string(),
        "() { :; }; echo 93e4r0-cve-2014-6271: true;echo;echo;".to_string(),
    ));
    headers.push((
        "referer".to_string(),
        "() { _; } >_[$($())] { echo 93e4r0-cve-2014-6278: true; echo;echo; }".to_string(),
    ));

    let mut dirs: Vec<String> = cgidirs.split_whitespace().map(str::to_string).collect();
    dirs.push("/".to_string());
    let mut found_6271 = false;
    let mut found_6278 = false;

    // Nikto's guard: if a plain request already echoes the marker in the body,
    // the server reflects request headers, so body matches are meaningless and
    // only a response header can prove exploitability.
    let checkcontent = match client.fetch("GET", "/", &headers, "").await {
        Ok(r) => !r.body.contains("93e4r0-cve"),
        Err(_) => true,
    };

    for dir in dirs {
        if found_6271 && found_6278 {
            break;
        }
        if let Ok(r) = client.fetch("GET", &dir, &headers, "").await {
            let h6271 = r
                .headers
                .get("93e4r0-cve-2014-6271")
                .map(|v| v.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !found_6271
                && (h6271 || (checkcontent && r.body.contains("93e4r0-cve-2014-6271: true")))
            {
                items.push(Item::new(
                    "999947",
                    "GET",
                    &dir,
                    format!("{dir}: Site appears vulnerable to the 'shellshock' vulnerability."),
                    "CVE-2014-6271",
                ));
                found_6271 = true;
            }
            let h6278 = r
                .headers
                .get("93e4r0-cve-2014-6278")
                .map(|v| v.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !found_6278
                && (h6278 || (checkcontent && r.body.contains("93e4r0-cve-2014-6278: true")))
            {
                items.push(Item::new(
                    "999946",
                    "GET",
                    &dir,
                    format!("{dir}: Site appears vulnerable to the 'shellshock' vulnerability."),
                    "CVE-2014-6278",
                ));
                found_6278 = true;
            }
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_list_is_deduped_case_insensitively() {
        assert_eq!(
            split_methods("GET, get, POST,,OPTIONS"),
            vec!["GET", "POST", "OPTIONS"]
        );
    }

    #[test]
    fn private_ranges() {
        assert!(is_private("10.0.0.5"));
        assert!(is_private("172.16.4.4"));
        assert!(is_private("192.168.1.1"));
        assert!(!is_private("8.8.8.8"));
        assert!(!is_private("172.32.0.1"));
    }
}
