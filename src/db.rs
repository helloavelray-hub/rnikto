use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Nikto databases are "fully quoted" CSV where backslash escapes are used
/// inside fields (`\"` for a literal quote, `\.` stays as-is because it is a
/// regex escape). A plain RFC4180 parser would eat the regex backslashes.
pub fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    cur.push('\\');
                }
            }
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Nikto stores request bodies/headers with C-style escapes.
pub fn unescape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn strip_comment(line: &str) -> &str {
    if !line.contains('#') {
        return line;
    }
    let mut in_quotes = false;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if in_quotes && c == '\\' {
            chars.next();
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
        } else if c == '#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

#[derive(Debug, Clone)]
pub struct Test {
    pub id: String,
    pub references: String,
    pub tuning: String,
    pub uri: String,
    pub method: String,
    pub dsl: String,
    pub message: String,
    pub data: String,
    pub headers: String,
}

#[derive(Debug, Clone)]
pub struct ContentSearch {
    pub id: String,
    pub references: String,
    pub pattern: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct OptMethod {
    pub id: String,
    pub method: String,
    pub references: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Outdated {
    pub id: String,
    pub pattern: String,
    pub version: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ServerMsg {
    pub id: String,
    pub pattern: String,
    pub reference: String,
    pub message: String,
}

pub struct Databases {
    pub tests: Vec<Test>,
    pub variables: HashMap<String, String>,
    pub useragents: Vec<String>,
    pub outdated: Vec<Outdated>,
    pub server_msgs: Vec<ServerMsg>,
    pub suggested_headers: Vec<(String, String)>,
    pub content_search: Vec<ContentSearch>,
    pub favicons: HashMap<String, (String, String)>,
    pub multiple_index: Vec<String>,
    pub opt_methods: Vec<OptMethod>,
    pub headers_common: HashSet<String>,
}

fn read_lines(path: &Path) -> Result<Vec<String>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(raw.lines().map(|l| l.to_string()).collect())
}

impl Databases {
    pub fn find_dir(explicit: Option<&Path>) -> Result<PathBuf> {
        if let Some(p) = explicit {
            if p.is_dir() {
                return Ok(p.to_path_buf());
            }
            bail!("--db {} is not a directory", p.display());
        }
        let mut candidates: Vec<PathBuf> = vec![
            PathBuf::from("data"),
            PathBuf::from("../nikto/program/databases"),
            PathBuf::from("nikto/program/databases"),
            PathBuf::from("/usr/share/nikto/databases"),
            PathBuf::from("/usr/lib/nikto/databases"),
            PathBuf::from("/opt/nikto/program/databases"),
        ];
        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(&home).join("tools/nikto/program/databases"));
            candidates
                .push(PathBuf::from(&home).join(".local/share/rnikto/nikto/program/databases"));
        }
        for c in &candidates {
            if c.join("db_tests").is_file() {
                return Ok(c.clone());
            }
        }
        bail!(
            "Nikto databases not found; pass --db /path/to/nikto/program/databases (searched: {})",
            candidates
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let mut variables = HashMap::new();
        let mut useragents = Vec::new();
        let mut outdated = Vec::new();
        let mut server_msgs = Vec::new();
        let mut suggested_headers = Vec::new();
        let mut content_search = Vec::new();
        let mut favicons = HashMap::new();
        let mut multiple_index = Vec::new();
        let mut opt_methods = Vec::new();
        let mut headers_common = HashSet::new();
        let mut tests = Vec::new();
        let mut seen_tests = HashSet::new();

        // ---- db_variables -------------------------------------------------
        for line in read_lines(&dir.join("db_variables"))? {
            let line = strip_comment(&line).trim();
            if !line.starts_with('@') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if !k.is_empty() && !v.is_empty() {
                    variables.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }

        // ---- db_useragents ------------------------------------------------
        for line in read_lines(&dir.join("db_useragents"))? {
            let line = strip_comment(&line).trim();
            if line.is_empty() || line.starts_with('"') && line.len() < 3 {
                continue;
            }
            let ua = line.trim_matches('"').to_string();
            if !ua.is_empty() {
                useragents.push(ua);
            }
        }

        // ---- db_outdated --------------------------------------------------
        for line in read_lines(&dir.join("db_outdated"))? {
            let line = strip_comment(&line).trim();
            if line.is_empty() || !line.starts_with('"') {
                continue;
            }
            let f = parse_csv_line(line);
            if f.len() < 4 {
                continue;
            }
            outdated.push(Outdated {
                id: f[0].clone(),
                pattern: f[1].clone(),
                version: f[2].clone(),
                message: f[3].clone(),
            });
        }

        // ---- db_server_msgs ------------------------------------------------
        for line in read_lines(&dir.join("db_server_msgs"))? {
            let line = strip_comment(&line).trim();
            if line.is_empty() || !line.starts_with('"') {
                continue;
            }
            let f = parse_csv_line(line);
            if f.len() < 4 || f[0] == "nikto_id" {
                continue;
            }
            server_msgs.push(ServerMsg {
                id: f[0].clone(),
                pattern: f[1].clone(),
                reference: f[2].clone(),
                message: f[3].clone(),
            });
        }

        // ---- db_headers_suggested -----------------------------------------
        if let Ok(lines) = read_lines(&dir.join("db_headers_suggested")) {
            for line in lines {
                let line = strip_comment(&line).trim();
                if line.is_empty() || !line.starts_with('"') {
                    continue;
                }
                let f = parse_csv_line(line);
                if f.len() >= 2 && !f[0].is_empty() && f[0] != "header" {
                    suggested_headers.push((f[0].to_ascii_lowercase(), f[1].clone()));
                }
            }
        }

        // ---- db_content_search ---------------------------------------------
        if let Ok(lines) = read_lines(&dir.join("db_content_search")) {
            for line in lines {
                let line = strip_comment(&line).trim();
                if line.is_empty() || !line.starts_with('"') {
                    continue;
                }
                let f = parse_csv_line(line);
                if f.len() < 4 || f[0] == "nikto_id" {
                    continue;
                }
                content_search.push(ContentSearch {
                    id: f[0].clone(),
                    references: f[1].clone(),
                    pattern: f[2].clone(),
                    message: f[3].clone(),
                });
            }
        }

        // ---- db_favicon ------------------------------------------------------
        if let Ok(lines) = read_lines(&dir.join("db_favicon")) {
            for line in lines {
                let line = strip_comment(&line).trim();
                if line.is_empty() || !line.starts_with('"') {
                    continue;
                }
                let f = parse_csv_line(line);
                if f.len() < 3 || f[0] == "nikto_id" {
                    continue;
                }
                favicons.insert(f[1].to_ascii_lowercase(), (f[0].clone(), f[2].clone()));
            }
        }

        // ---- db_multiple_index ----------------------------------------------
        if let Ok(lines) = read_lines(&dir.join("db_multiple_index")) {
            for line in lines {
                let line = strip_comment(&line).trim().trim_matches('"');
                if line.is_empty() || line == "index" {
                    continue;
                }
                multiple_index.push(line.to_string());
            }
        }

        // ---- db_options -------------------------------------------------------
        if let Ok(lines) = read_lines(&dir.join("db_options")) {
            for line in lines {
                let line = strip_comment(&line).trim();
                if line.is_empty() || !line.starts_with('"') {
                    continue;
                }
                let f = parse_csv_line(line);
                if f.len() < 4 || f[0] == "nikto_id" {
                    continue;
                }
                opt_methods.push(OptMethod {
                    id: f[0].clone(),
                    method: f[1].to_ascii_uppercase(),
                    references: f[2].clone(),
                    message: f[3].clone(),
                });
            }
        }

        // ---- db_headers_common -------------------------------------------------
        if let Ok(lines) = read_lines(&dir.join("db_headers_common")) {
            for line in lines {
                let line = strip_comment(&line).trim().trim_matches('"');
                if line.is_empty() || line == "header" {
                    continue;
                }
                headers_common.insert(line.to_ascii_lowercase());
            }
        }

        // ---- db_tests ------------------------------------------------------
        for line in read_lines(&dir.join("db_tests"))? {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || !line.starts_with('"') {
                continue;
            }
            let f = parse_csv_line(line);
            if f.len() < 7 {
                continue;
            }
            // Nikto keys tests by id, later duplicates overwrite earlier ones.
            if seen_tests.contains(&f[0]) {
                tests.retain(|t: &Test| t.id != f[0]);
            }
            seen_tests.insert(f[0].clone());
            tests.push(Test {
                id: f[0].clone(),
                references: f[1].clone(),
                tuning: f[2].clone(),
                uri: f[3].clone(),
                method: f[4].to_ascii_uppercase(),
                dsl: f[5].clone(),
                message: f[6].clone(),
                data: f.get(7).cloned().unwrap_or_default(),
                headers: f.get(8).cloned().unwrap_or_default(),
            });
        }

        if tests.is_empty() {
            bail!("no tests loaded from {}", dir.join("db_tests").display());
        }

        Ok(Self {
            tests,
            variables,
            useragents,
            outdated,
            server_msgs,
            suggested_headers,
            content_search,
            favicons,
            multiple_index,
            opt_methods,
            headers_common,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_keeps_regex_escapes() {
        let f = parse_csv_line(r#""001","","2","/x","GET","BODY:\(www\.ebdesk\.com\)","m","","""#);
        assert_eq!(f[5], r"BODY:\(www\.ebdesk\.com\)");
        assert_eq!(f.len(), 9);
    }

    #[test]
    fn csv_handles_escaped_quote() {
        let f = parse_csv_line(r#""001","say \"hi\"","x""#);
        assert_eq!(f[1], r#"say "hi""#);
    }
}
