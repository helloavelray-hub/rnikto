use crate::model::Response;
use fancy_regex::Regex as FancyRegex;
use regex::Regex;

/// Nikto patterns are Perl regexes. Almost all of them compile with the `regex`
/// crate; the rest (lookarounds, backreferences) fall back to `fancy-regex`.
pub enum Matcher {
    Fast(Regex),
    Fancy(FancyRegex),
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Matcher::Fast(re) => write!(f, "re({})", re.as_str()),
            Matcher::Fancy(re) => write!(f, "fancy({})", re.as_str()),
        }
    }
}

impl Matcher {
    pub fn compile(pattern: &str) -> Option<Self> {
        let p = preprocess(pattern);
        if let Ok(re) = Regex::new(&p) {
            return Some(Matcher::Fast(re));
        }
        if let Ok(re) = FancyRegex::new(&p) {
            return Some(Matcher::Fancy(re));
        }
        None
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        match self {
            Matcher::Fast(re) => re.is_match(haystack),
            Matcher::Fancy(re) => re.is_match(haystack).unwrap_or(false),
        }
    }
}

/// Mirrors Nikto's compile_regex(): unescape the DSL delimiters unless they sit
/// inside a literal `\(...\)` block, and repair escaped quotes / trailing `\`.
fn preprocess(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;

    // depth of literal "\(" blocks
    let mut literal_depth = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            if n == '(' {
                literal_depth += 1;
            } else if n == ')' && literal_depth > 0 {
                literal_depth -= 1;
                out.push(')');
                i += 2;
                continue;
            }
            if literal_depth == 0 && matches!(n, '|' | '!' | '&' | ':') {
                out.push(n);
                i += 2;
                continue;
            }
            if n == '"' {
                out.push('"');
                i += 2;
                continue;
            }
            out.push(c);
            out.push(n);
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }

    // A trailing single backslash would be an invalid regex.
    if out.ends_with('\\') && !out.ends_with("\\\\") {
        out.push('\\');
    }
    out
}

#[derive(Debug)]
pub enum Cond {
    Code(Matcher),
    Body(Matcher),
    Header { name: String, re: Option<Matcher> },
    Cookie { name: String, re: Option<Matcher> },
}

#[derive(Debug, Default)]
pub struct Dsl {
    pos: Vec<Cond>,
    neg: Vec<Cond>,
    or_groups: Vec<Vec<Dsl>>,
    not_groups: Vec<Vec<Dsl>>,
}

impl Dsl {
    pub fn parse(input: &str) -> Option<Dsl> {
        let input = input.trim();
        if input.is_empty() {
            return None;
        }
        let alts = split_top_level(input, "||");
        if alts.len() > 1 {
            let groups: Option<Vec<Dsl>> = alts.iter().map(|a| Dsl::parse(a)).collect();
            return Some(Dsl {
                or_groups: vec![groups?],
                ..Default::default()
            });
        }

        let mut dsl = Dsl::default();
        for token in split_top_level(input, "&&") {
            let mut t = token.trim().to_string();
            if t.len() > 1 {
                t = t.trim_end_matches(',').trim().to_string();
            }
            if t.is_empty() {
                continue;
            }
            let mut negated = false;
            if let Some(stripped) = t.strip_prefix('!') {
                negated = true;
                t = stripped.trim().to_string();
            }

            if is_group(&t) {
                let inner = &t[1..t.len() - 1];
                let alts = split_top_level(inner, "||");
                let mut parsed = Vec::new();
                for a in alts {
                    parsed.push(Dsl::parse(&a)?);
                }
                if negated {
                    dsl.not_groups.push(parsed);
                } else {
                    dsl.or_groups.push(parsed);
                }
                continue;
            }

            if t.starts_with('(') && !t.starts_with("(?") {
                return None; // unbalanced group
            }

            let (kind, pattern) = t.split_once(':')?;
            let kind = kind.trim().to_ascii_uppercase();
            let cond = match kind.as_str() {
                "CODE" => Cond::Code(Matcher::compile(pattern)?),
                "BODY" => {
                    if pattern.is_empty() {
                        return None;
                    }
                    Cond::Body(Matcher::compile(pattern)?)
                }
                "HEADER" => {
                    let (name, val) = match pattern.split_once(':') {
                        Some((n, v)) => (n, v),
                        None => (pattern, ""),
                    };
                    Cond::Header {
                        name: name.trim().to_ascii_lowercase(),
                        re: if val.trim().is_empty() {
                            None
                        } else {
                            Some(Matcher::compile(val.trim_start())?)
                        },
                    }
                }
                "COOKIE" => {
                    let (name, val) = match pattern.split_once(':') {
                        Some((n, v)) => (n, v),
                        None => (pattern, ""),
                    };
                    Cond::Cookie {
                        name: name.trim().to_ascii_lowercase(),
                        re: if val.trim().is_empty() {
                            None
                        } else {
                            Some(Matcher::compile(val.trim_start())?)
                        },
                    }
                }
                _ => return None,
            };
            if negated {
                dsl.neg.push(cond);
            } else {
                dsl.pos.push(cond);
            }
        }
        Some(dsl)
    }

    pub fn evaluate(&self, resp: &Response) -> bool {
        let status = resp.status.to_string();

        for c in &self.neg {
            if cond_matches(c, &status, resp) {
                return false;
            }
        }
        for c in &self.pos {
            if !cond_matches(c, &status, resp) {
                return false;
            }
        }
        for group in &self.or_groups {
            if !group.iter().any(|alt| alt.evaluate(resp)) {
                return false;
            }
        }
        for group in &self.not_groups {
            if group.iter().any(|alt| alt.evaluate(resp)) {
                return false;
            }
        }
        true
    }

    /// True when the DSL can only be satisfied by body content, so a soft-404
    /// heuristic must not suppress the hit (same rule as Nikto's
    /// dsl_requires_body_match()).
    pub fn requires_body_match(&self) -> bool {
        if self.pos.iter().any(|c| matches!(c, Cond::Body(_))) {
            return true;
        }
        // Only one alternative in an OR group has to match, so the group only
        // proves a body match when every alternative needs one.
        for group in &self.or_groups {
            if !group.is_empty() && group.iter().all(|alt| alt.requires_body_match()) {
                return true;
            }
        }
        false
    }
}

fn cond_matches(c: &Cond, status: &str, resp: &Response) -> bool {
    match c {
        Cond::Code(re) => re.is_match(status),
        Cond::Body(re) => re.is_match(&resp.body),
        Cond::Header { name, re } => match resp.headers.get(name) {
            Some(v) => re.as_ref().map(|r| r.is_match(v)).unwrap_or(true),
            None => false,
        },
        Cond::Cookie { name, re } => match resp.cookies.get(name) {
            Some(v) => re.as_ref().map(|r| r.is_match(v)).unwrap_or(true),
            None => false,
        },
    }
}

/// Split on a two-character DSL delimiter, skipping escapes, character classes
/// and anything inside parentheses.
fn split_top_level(s: &str, delim: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let d: Vec<char> = delim.chars().collect();
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_class = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            cur.push(c);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '(' {
            depth += 1;
        } else if c == ')' {
            if depth > 0 {
                depth -= 1;
            }
        } else if depth == 0 && i + d.len() <= chars.len() && chars[i..i + d.len()] == d[..] {
            parts.push(std::mem::take(&mut cur));
            i += d.len();
            continue;
        }
        cur.push(c);
        i += 1;
    }
    parts.push(cur);
    parts
}

fn is_group(t: &str) -> bool {
    if t.len() < 2 || !t.starts_with('(') || !t.ends_with(')') || t.starts_with("(?") {
        return false;
    }
    let chars: Vec<char> = t.chars().collect();
    let mut depth = 0i32;
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
        } else if c == '[' {
            in_class = true;
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 && i != chars.len() - 1 {
                return false;
            }
        }
        i += 1;
    }
    depth == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(code: u16, body: &str) -> Response {
        let mut r = Response {
            status: code,
            body: body.to_string(),
            ..Default::default()
        };
        r.headers.insert("server".into(), "Apache/2.4.49".into());
        r
    }

    #[test]
    fn code_and_body() {
        let d = Dsl::parse("CODE:200&&BODY:Server Version").unwrap();
        assert!(d.evaluate(&resp(200, "Server Version: Apache")));
        assert!(!d.evaluate(&resp(404, "Server Version: Apache")));
        assert!(!d.evaluate(&resp(200, "nope")));
    }

    #[test]
    fn negation() {
        let d = Dsl::parse("!HEADER:x-frame-options").unwrap();
        assert!(d.evaluate(&resp(200, "")));
        let mut r = resp(200, "");
        r.headers.insert("x-frame-options".into(), "DENY".into());
        assert!(!d.evaluate(&r));
    }

    #[test]
    fn alternation() {
        let d = Dsl::parse("CODE:200|500&&BODY:admin").unwrap();
        assert!(d.evaluate(&resp(500, "admin")));
    }
}

#[cfg(test)]
mod fuzz_smoke {
    use super::*;
    use rand::Rng;

    /// The DSL comes from a 7,224-line database and user-supplied `-id`
    /// filters, so parsing must never panic on garbage. This is a cheap
    /// deterministic fuzz loop, not a full libFuzzer run.
    #[test]
    fn random_inputs_never_panic() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xC0FFEE);
        let alphabet: &[u8] =
            b"CODE:BODY:HEADER:COOKIE:!&|()~=0123456789abcXYZ \t\r\n@:/._-\"\\[]{}?*+^$";
        let resp = Response::default();
        for _ in 0..20_000 {
            let len = rng.gen_range(0..64);
            let s: String = (0..len)
                .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
                .collect();
            if let Some(d) = Dsl::parse(&s) {
                let _ = d.evaluate(&resp);
                let _ = d.requires_body_match();
            }
        }
    }

    #[test]
    fn deeply_nested_groups_terminate() {
        let deep = format!("{}CODE:200{}", "(".repeat(64), ")".repeat(64));
        if let Some(d) = Dsl::parse(&deep) {
            let _ = d.evaluate(&Response::default());
        }
    }
}
