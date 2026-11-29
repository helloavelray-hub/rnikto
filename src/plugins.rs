use crate::db::{Databases, Outdated, ServerMsg};
use crate::model::{Item, Response};

/// Header names Nikto treats as fingerprint-bearing (db_variables
/// @INTERESTING_HEADERS). We keep the same list bundled with the code so the
/// scan still works if the variable is absent from a user database.
pub const INTERESTING_HEADERS: &[&str] = &[
    "commerce-server-software",
    "daap-server",
    "dasl",
    "datacenter",
    "dav",
    "generator",
    "hosted-by",
    "hosted-with",
    "microsoftofficewebserver",
    "microsoftsharepointteamservices",
    "ms-author-via",
    "powered-by",
    "server-name",
    "serverid",
    "servlet-engine",
    "via",
    "x-aspnet-version",
    "x-blackboard-product",
    "x-cocoon-version",
    "x-compressed-by",
    "x-dmuser",
    "x-gallery-version",
    "x-hosted-at",
    "x-hostname",
    "x-isp",
    "x-powered-by",
    "x-responding-server",
    "x-served-by",
    "x-server",
    "x-server-name",
    "x-webserver",
    "x-owa-version",
    "access-control-allow-origin",
    "x-application-context",
    "cneonction",
    "nncoection",
    "xxx-real-ip",
    "bae-env-addr-sql-ip",
    "bae-env-addr-sql-port",
    "cf-connecting-ip",
    "fastly-client-ip",
    "incap-client-ip",
    "real-ip",
    "rlnclientipaddr",
    "true-client-ip",
    "x-clientip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-ip",
    "x-nokia-ipaddress",
    "x-real-ip",
    "x-wap-network-client-ip",
    "reason-code",
];

/// Nikto's "interesting header" check (nikto_id 000287). The first occurrence
/// per header wins because the caller dedupes by message.
pub fn interesting_header_items(resp: &Response, uri: &str) -> Vec<Item> {
    let mut items = Vec::new();
    for name in INTERESTING_HEADERS {
        if let Some(value) = resp.headers.get(*name) {
            let cleaned: String = value.replace(['\r', '\n'], " ");
            items.push(Item::new(
                "000287",
                "GET",
                uri,
                format!("{uri}: Retrieved {name} header: {cleaned}"),
                "",
            ));
        }
    }
    items
}

/// Nikto's suggested-security-header check (nikto_id 013587).
pub fn suggested_header_items(resp: &Response, uri: &str, db: &Databases) -> Vec<Item> {
    let mut items = Vec::new();
    for (name, reference) in &db.suggested_headers {
        if !resp.headers.contains_key(name) {
            items.push(Item::new(
                "013587",
                "GET",
                uri,
                format!("{uri}: Suggested security header missing: {name}"),
                reference,
            ));
        }
    }
    items
}

fn is_platform_component(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower == "win32"
        || lower == "win64"
        || lower == "(win32)"
        || lower == "(win64)"
        || lower == "linux-mandrake"
}

/// Port of the banner-splitting half of nikto_outdated.plugin.
pub fn banner_components(banner: &str, powered_by: Option<&str>) -> Vec<String> {
    let mut comps: Vec<String> = Vec::new();
    let mut banner = banner.replace("(Win32)", "").replace("(Win64)", "");
    banner = banner.trim().to_string();
    if banner.is_empty() {
        // still allow X-Powered-By below
    } else if banner.to_ascii_lowercase().contains("apache")
        || (banner.split_whitespace().count() > 1 && banner.contains('/'))
    {
        for item in banner.split_whitespace() {
            if !item.is_empty() && !is_platform_component(item) {
                comps.push(item.to_string());
            }
        }
    } else if banner.to_ascii_lowercase().contains("weblogic") {
        let t: Vec<&str> = banner.split_whitespace().collect();
        if t.len() >= 2 {
            comps.push(format!("{}/{}", t[0], t[1]));
        }
    } else if banner.to_ascii_lowercase().contains("jetty(") {
        if let Some(start) = banner.find('(') {
            if let Some(end) = banner[start..].find(')') {
                comps.push(format!("Jetty/{}", &banner[start + 1..start + end]));
            }
        }
    } else if banner.contains('/') {
        comps.push(banner.clone());
    } else {
        // Use the last non-alphanumeric char as a separator and drop the tail.
        let sepr = banner
            .chars()
            .rev()
            .find(|c| !c.is_ascii_alphanumeric() && *c != '.' && *c != '(' && *c != ')');
        match sepr {
            Some(sep) => {
                let parts: Vec<&str> = banner.split(sep).collect();
                if parts.len() > 1 {
                    comps.push(parts[..parts.len() - 1].join(" ").trim().to_string());
                } else {
                    comps.push(banner.clone());
                }
            }
            None => comps.push(banner.clone()),
        }
    }

    if let Some(p) = powered_by {
        let p = p.trim();
        if !p.is_empty() {
            comps.push(p.to_string());
            if let Some(first) = p.split_whitespace().next() {
                if first != p {
                    comps.push(first.to_string());
                }
            }
        }
    }

    comps.sort();
    comps.dedup();
    comps
}

fn numericize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_digit() || c == '.' {
            out.push(c);
        } else {
            out.push('.');
            out.push_str(&(c as u32).to_string());
            out.push('.');
        }
    }
    let mut cleaned = String::with_capacity(out.len());
    let mut prev_dot = false;
    for c in out.chars() {
        if c == '.' {
            if !prev_dot {
                cleaned.push(c);
            }
            prev_dot = true;
        } else {
            cleaned.push(c);
            prev_dot = false;
        }
    }
    cleaned.trim_matches('.').to_string()
}

/// Port of vereval(): returns true when the running version is older than the
/// version listed in db_outdated.
fn version_is_old(current: &str, running: &str, name_pattern: &str) -> bool {
    let sep = match name_pattern.chars().last() {
        Some(c) if !c.is_ascii_alphanumeric() => c,
        _ => '/',
    };
    let cur_tail = current
        .rsplit(sep)
        .next()
        .unwrap_or(current)
        .to_ascii_lowercase();
    let run_tail = running
        .rsplit(sep)
        .next()
        .unwrap_or(running)
        .to_ascii_lowercase();
    let cur = numericize(&cur_tail);
    let run = numericize(&run_tail);

    let cv: Vec<i64> = cur
        .split('.')
        .map(|p| p.parse::<i64>().unwrap_or(0))
        .collect();
    let rv: Vec<i64> = run
        .split('.')
        .map(|p| p.parse::<i64>().unwrap_or(0))
        .collect();

    let len = cv.len().max(rv.len());
    for i in 0..len {
        let a = *cv.get(i).unwrap_or(&0);
        let b = *rv.get(i).unwrap_or(&0);
        if a > b {
            return true;
        }
        if a < b {
            return false;
        }
    }
    false
}

pub fn outdated_items(components: &[String], db: &Databases) -> Vec<Item> {
    let mut items = Vec::new();
    let patterns: Vec<(regex::Regex, &Outdated)> = db
        .outdated
        .iter()
        .filter_map(|o| {
            let anchored = format!("^(?:{})", o.pattern);
            regex::RegexBuilder::new(&anchored)
                .case_insensitive(true)
                .build()
                .ok()
                .map(|re| (re, o))
        })
        .collect();

    for comp in components {
        if comp.to_ascii_lowercase().starts_with("cache-") || is_platform_component(comp) {
            continue;
        }
        for (re, entry) in &patterns {
            if !re.is_match(comp) {
                continue;
            }
            if version_is_old(&entry.version, comp, &entry.pattern) {
                let msg = entry
                    .message
                    .replace("@RUNNING_VER", comp)
                    .replace("@CURRENT_VER", &entry.version);
                items.push(Item::new(&entry.id, "HEAD", "", msg, ""));
            }
        }
    }
    items
}

pub fn server_msg_items(server: &str, db: &Databases) -> Vec<Item> {
    let mut items = Vec::new();
    if server.is_empty() {
        return items;
    }
    for ServerMsg {
        id,
        pattern,
        reference,
        message,
    } in &db.server_msgs
    {
        if let Ok(re) = regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
        {
            if let Some(c) = re.captures(server) {
                let matched = c.get(0).map(|m| m.as_str()).unwrap_or(server);
                items.push(Item::new(
                    id,
                    "HEAD",
                    "",
                    format!("/: {matched} - {message}"),
                    reference,
                ));
            }
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(version_is_old("2.4.68", "Apache/2.4.49", "Apache/"));
        assert!(!version_is_old("2.4.68", "Apache/2.4.70", "Apache/"));
        assert!(!version_is_old("2.4.68", "Apache/2.4.68", "Apache/"));
    }

    #[test]
    fn banner_split() {
        let c = banner_components("Apache/2.4.49 (Unix) OpenSSL/1.1.1", Some("PHP/7.4.3"));
        assert!(c.contains(&"Apache/2.4.49".to_string()));
        assert!(c.contains(&"OpenSSL/1.1.1".to_string()));
        assert!(c.contains(&"PHP/7.4.3".to_string()));
    }
}
