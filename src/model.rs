use std::collections::HashMap;

/// One HTTP response as the matcher sees it. Header names are lower-cased and
/// duplicate values are joined with ", " exactly like Nikto's rebuild_response().
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub cookies: HashMap<String, String>,
    pub set_cookies: Vec<String>,
    pub body: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// A single finding, mirroring Nikto's result tuple.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Item {
    pub id: String,
    pub method: String,
    pub uri: String,
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub references: String,
}

impl Item {
    pub fn new(id: &str, method: &str, uri: &str, message: String, references: &str) -> Self {
        Self {
            id: id.to_string(),
            method: method.to_string(),
            uri: uri.to_string(),
            message,
            references: references.to_string(),
        }
    }

    /// Nikto's add_vulnerability() guarantees a trailing period and appends the
    /// reference with " See: ...". The console line is "+ [id] message".
    pub fn rendered_message(&self) -> String {
        let mut m = self.message.clone();
        if !m.ends_with('.') {
            m.push('.');
        }
        if !self.references.is_empty() {
            m.push_str(" See: ");
            m.push_str(&expand_advisory_links(&self.references));
        }
        m
    }

    pub fn console_line(&self) -> String {
        format!("+ [{}] {}", self.id, self.rendered_message())
    }
}

pub struct ScanReport {
    pub host: String,
    pub ip: String,
    pub port: u16,
    pub server: String,
    pub items: Vec<Item>,
    pub requests: usize,
    pub errors: usize,
    pub elapsed: std::time::Duration,
    /// True when `--maxtime` stopped the scan before every test ran.
    pub truncated: bool,
}

/// Port of Nikto's expand_advisory_links(): bare CVE / CERT / MS identifiers in
/// the `references` column become clickable advisory URLs.
fn expand_advisory_links(refs: &str) -> String {
    let mut out = String::with_capacity(refs.len() + 32);
    let mut token = String::new();

    fn flush(token: &mut String, out: &mut String) {
        if token.is_empty() {
            return;
        }
        let b = token.as_bytes();
        let is_cve = b.len() >= 13
            && b.starts_with(b"CVE-")
            && b[4..8].iter().all(u8::is_ascii_digit)
            && b[8] == b'-'
            && b[9..].iter().all(u8::is_ascii_digit);
        if is_cve {
            out.push_str("https://nvd.nist.gov/vuln/detail/");
            out.push_str(token);
        } else if b.len() == 13
            && b[0] == b'C'
            && b[1] == b'A'
            && b[2] == b'-'
            && (b[3] == b'1' || b[3] == b'2')
            && b[4..7].iter().all(u8::is_ascii_digit)
            && b[7] == b'-'
            && b[8..13].iter().all(u8::is_ascii_digit)
        {
            out.push_str("https://www.cert.org/advisories/");
            out.push_str(token);
            out.push_str(".html");
        } else if b.len() == 8
            && b[0].eq_ignore_ascii_case(&b'M')
            && b[1].eq_ignore_ascii_case(&b'S')
            && b[2..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'-'
            && b[5..8].iter().all(u8::is_ascii_digit)
        {
            out.push_str("https://docs.microsoft.com/en-us/security-updates/securitybulletins/20");
            out.push_str(&token[2..4]);
            out.push('/');
            out.push_str(token);
        } else {
            out.push_str(token);
        }
        token.clear();
    }

    for c in refs.chars() {
        if c.is_whitespace() || c == ',' {
            flush(&mut token, &mut out);
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_reference_becomes_advisory_url() {
        let item = Item::new("1", "GET", "/", "x".into(), "CVE-2014-6271");
        assert_eq!(
            item.rendered_message(),
            "x. See: https://nvd.nist.gov/vuln/detail/CVE-2014-6271"
        );
    }

    #[test]
    fn cwe_reference_is_left_alone() {
        let item = Item::new("1", "GET", "/", "x".into(), "CWE-552");
        assert_eq!(item.rendered_message(), "x. See: CWE-552");
    }
}
