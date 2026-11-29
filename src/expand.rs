use rand::Rng;
use std::collections::HashMap;

const MAX_DEPTH: usize = 8;
const MAX_EXPANSIONS: usize = 4096;

/// Port of Nikto's change_variables(): substitute @JUNK/@IP/@HOSTNAME, then
/// recursively explode the first `@NAME` found into every whitespace-separated
/// value from db_variables.
pub fn expand(
    uri: &str,
    variables: &HashMap<String, String>,
    ip: &str,
    hostname: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    expand_inner(uri, variables, ip, hostname, 0, &mut out);
    out.truncate(MAX_EXPANSIONS);
    out
}

fn expand_inner(
    uri: &str,
    variables: &HashMap<String, String>,
    ip: &str,
    hostname: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if out.len() >= MAX_EXPANSIONS {
        return;
    }
    if depth > MAX_DEPTH {
        out.push(uri.to_string());
        return;
    }

    let mut s = uri.to_string();
    if s.contains("@JUNK(") {
        s = expand_junk(&s);
    }
    s = s.replace("@IP", ip).replace("@HOSTNAME", hostname);

    if s.contains("@LFI(") {
        // Local file inclusion checks need a parameterised target; not ported.
        return;
    }

    // Longest name first so @PHPINFODIRS is not matched by a shorter prefix.
    let mut keys: Vec<&String> = variables
        .keys()
        .filter(|k| !k.starts_with("@LFI"))
        .filter(|k| s.contains(k.as_str()))
        .collect();
    if keys.is_empty() {
        out.push(s);
        return;
    }
    keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
    let name = keys[0].clone();
    let value = variables.get(&name).cloned().unwrap_or_default();

    for part in value.split_whitespace() {
        let next = s.replace(name.as_str(), part);
        expand_inner(&next, variables, ip, hostname, depth + 1, out);
    }
}

fn expand_junk(s: &str) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("@JUNK(") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 6..];
        if let Some(end) = after.find(')') {
            let n = after[..end].parse::<usize>().unwrap_or(8).min(64);
            let charset: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
            for _ in 0..n {
                out.push(charset[rng.gen_range(0..charset.len())]);
            }
            rest = &after[end + 1..];
        } else {
            out.push_str("@JUNK(");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_variable_cartesian() {
        let mut v = HashMap::new();
        v.insert("@A".to_string(), "/x/ /y/".to_string());
        v.insert("@B".to_string(), "1 2".to_string());
        let mut got = expand("@A@B", &v, "127.0.0.1", "host");
        got.sort();
        assert_eq!(got, vec!["/x/1", "/x/2", "/y/1", "/y/2"]);
    }

    #[test]
    fn junk_is_typed() {
        let v = HashMap::new();
        let got = expand("/@JUNK(12).txt", &v, "1.2.3.4", "h");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].len(), "/".len() + 12 + 4);
    }
}
