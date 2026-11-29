//! `-mutate` support: Nikto's dictionary mutations (password files,
//! directories, CGI names, Apache users, CGI directories).
//!
//! Nikto 2.x folded the old `-mutate` modes into the `tests` (passfiles/all)
//! and `apacheusers` plugins; the mode numbers exposed here are the classic
//! ones documented by this project's CLI:
//!
//! | mode | meaning                                   | dictionary                     |
//! |------|-------------------------------------------|--------------------------------|
//! | 1    | password file names                       | `@PASSWORDDIRS`/`@PASSWORDFILES` |
//! | 2    | directory names                           | built-in directory list        |
//! | 3    | CGI script names                          | `@SHELLSHOCK`                  |
//! | 4    | Apache `/~user` enumeration               | `@USERS`                       |
//! | 5    | CGI directory names                       | built-in CGI directory list    |
//! | 6    | all of the above                          |                                |
//!
//! Discovered paths are reported with Nikto's mutation ID 299998 and the same
//! message style as `testfile()`: `"$uri: file found during $name mutation"`.

use crate::model::{Item, Response};
use crate::plugin::Ctx;
use std::collections::{HashMap, HashSet};

/// Nikto's `testfile()` finding ID for mutation hits.
const MUTATION_ID: &str = "299998";
/// Hard ceiling for every request fired by this module (probes included).
const MAX_REQUESTS: usize = 2000;
/// Upper bound on parallel in-flight mutation probes.
const MAX_IN_FLIGHT: usize = 8;

const DEFAULT_PASS_DIRS: &[&str] = &[
    "/",
    "/admin/",
    "/clients/",
    "/pass/",
    "/password/",
    "/passwords/",
    "/store/",
    "/users/",
    "/access/",
    "/members/",
    "/private/",
    "/ccbill/",
    "/dmr/",
    "/mastergate/",
    "/epoch/",
    "/netbilling/",
    "/webcash/",
    "/wwwjoin/",
    "/etc/security/",
];

const DEFAULT_PASS_FILES: &[&str] = &[
    "admins",
    "clients",
    "pass",
    "password",
    "passwords",
    "passwd",
    "passwd.adjunct",
    "store",
    "users",
    ".htpasswd",
    ".passwd",
];

/// File extensions from nikto_tests.plugin's passchecks(), most useful first.
const PASS_FILE_EXTS: &[&str] = &[
    "txt", "bak", "html", "php", "ini", "xml", "asp", "htm", "htx", "dat", "data", "dbc", "dbf",
    "exe", "lst", "php3",
];

const DEFAULT_DIRS: &[&str] = &[
    "admin",
    "backup",
    "backups",
    "bin",
    "config",
    "conf",
    "data",
    "db",
    "docs",
    "download",
    "downloads",
    "files",
    "images",
    "img",
    "include",
    "includes",
    "install",
    "internal",
    "log",
    "logs",
    "old",
    "private",
    "secure",
    "secret",
    "sql",
    "temp",
    "test",
    "tests",
    "tmp",
    "upload",
    "uploads",
    "web",
    "www",
];

const DEFAULT_CGI_SCRIPTS: &[&str] = &[
    "admin.cgi",
    "banner.cgi",
    "book.cgi",
    "cgiinfo.cgi",
    "cgitest.py",
    "count.cgi",
    "env.cgi",
    "environment.cgi",
    "formmail.cgi",
    "guestbook.cgi",
    "index.cgi",
    "index.php",
    "index.pl",
    "info.cgi",
    "login.cgi",
    "login.php",
    "login.pl",
    "php",
    "php4",
    "php5",
    "printenv",
    "search.cgi",
    "status",
    "test.cgi",
    "test-cgi",
    "test.cgi.php",
    "test.pl",
    "uname.cgi",
    "whois.cgi",
];

const DEFAULT_CGI_DIRS: &[&str] = &[
    "cgi-bin",
    "cgi",
    "cgibin",
    "cgi-local",
    "cgi-sys",
    "scripts",
    "cgi-home",
    "cgi-perl",
    "cgi-win",
    "cgi-exe",
    "cgiwrap",
    "scgi-bin",
    "fcgi-bin",
    "htbin",
    "cgis",
    "mpcgi",
    "ows-bin",
    "cgi-mod",
    "cgi-bin-sdb",
];

/// One `-mutate-options` dictionary entry: `file:key=value`.
#[derive(Debug, PartialEq, Eq)]
struct MutateSpec {
    file: String,
    key: String,
    value: String,
}

/// Parse `-mutate-options`. Nikto accepted `file:key=value` pairs (the legacy
/// option is unimplemented in current Nikto, so the exact syntax is ours to
/// keep simple): `file` is a word list, `key` names the dictionary
/// (`users`, `dirs`, `cgi`, `cgidirs`, `passfiles`) and `value` is either one
/// extra word or another word-list path.
fn parse_mutate_specs(raw: &str) -> Vec<MutateSpec> {
    let mut out = Vec::new();
    for spec in raw.split([',', ';']) {
        let spec = spec.trim();
        if spec.is_empty() {
            continue;
        }
        let Some((file, pairs)) = spec.rsplit_once(':') else {
            continue;
        };
        let Some((key, value)) = pairs.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if file.trim().is_empty() || key.is_empty() {
            continue;
        }
        out.push(MutateSpec {
            file: file.trim().to_string(),
            key,
            value: value.trim().to_string(),
        });
    }
    out
}

fn load_extra(raw: Option<&str>) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let Some(raw) = raw else { return out };
    for spec in parse_mutate_specs(raw) {
        let mut words = read_wordlist(&spec.file);
        if !spec.value.is_empty() {
            let from_file = read_wordlist(&spec.value);
            if from_file.is_empty() {
                words.push(spec.value);
            } else {
                words.extend(from_file);
            }
        }
        out.entry(spec.key).or_default().extend(words);
    }
    out
}

/// One word per line, `#` comments and blank lines dropped; unreadable files
/// contribute nothing.
fn read_wordlist(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Classic `-mutate` mode string: digits 1-6, `all`, and combinations such as
/// "13". Anything else is ignored.
fn parse_modes(raw: &str) -> Vec<u8> {
    let mut modes: Vec<u8> = Vec::new();
    let add = |mode: u8, modes: &mut Vec<u8>| {
        if !modes.contains(&mode) {
            modes.push(mode);
        }
    };
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("all") {
            for mode in 1..=5 {
                add(mode, &mut modes);
            }
            continue;
        }
        for ch in token.chars() {
            match ch {
                '1'..='5' => add(ch as u8 - b'0', &mut modes),
                '6' => {
                    for mode in 1..=5 {
                        add(mode, &mut modes);
                    }
                }
                _ => {}
            }
        }
    }
    modes.sort_unstable();
    modes
}

fn plugin_disabled(list: Option<&str>, name: &str) -> bool {
    let Some(list) = list else { return false };
    list.split([',', ';']).any(|token| {
        let token = token.trim();
        let Some(rest) = token.strip_prefix('-') else {
            return false;
        };
        let plugin = rest.split(['(', ':', '=']).next().unwrap_or("").trim();
        plugin.eq_ignore_ascii_case(name)
    })
}

/// Collapse duplicate slashes and guarantee exactly one leading slash while
/// preserving a trailing slash (which is meaningful for directory probes).
fn normalize_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 1);
    let mut last_was_slash = false;
    for (index, c) in raw.trim().chars().enumerate() {
        if c == '/' {
            if last_was_slash {
                continue;
            }
            last_was_slash = true;
        } else {
            last_was_slash = false;
        }
        if index == 0 && c != '/' {
            out.push('/');
        }
        out.push(c);
    }
    out
}

fn dir_slash(dir: &str) -> String {
    let mut out = normalize_path(dir);
    if !out.ends_with('/') {
        out.push('/');
    }
    out
}

fn var_words(ctx: &Ctx<'_>, name: &str) -> Vec<String> {
    ctx.db
        .variables
        .get(name)
        .map(|raw| raw.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

/// CGI directories worth probing first, best-known names ahead of the long
/// tail from db_variables.
fn prioritized_cgi_dirs(ctx: &Ctx<'_>) -> Vec<String> {
    fn rank(dir: &str) -> usize {
        match dir.trim_end_matches('/') {
            "/cgi-bin" => 0,
            "/cgi" => 1,
            "/bin" => 2,
            "/scripts" => 3,
            "/cgi-local" => 4,
            "/htbin" => 5,
            "/cgi-sys" => 6,
            other if other.ends_with("cgi") || other.ends_with("cgi-bin") => 7,
            _ => 8,
        }
    }
    let mut dirs: Vec<String> = ctx
        .cgidirs
        .split_whitespace()
        .map(dir_slash)
        .filter(|dir| dir != "/")
        .collect();
    dirs.sort_by_key(|dir| rank(dir));
    let mut seen = HashSet::new();
    dirs.retain(|dir| seen.insert(dir.to_ascii_lowercase()));
    dirs
}

/// passchecks(): `@PASSWORDDIRS` x `@PASSWORDFILES`, then each extension.
/// Ordered extension-major so the fixed request budget still covers every
/// directory at least once.
fn password_file_paths(ctx: &Ctx<'_>, extra: &[String]) -> Vec<String> {
    let mut dirs = var_words(ctx, "@PASSWORDDIRS");
    if dirs.is_empty() {
        dirs = DEFAULT_PASS_DIRS.iter().map(|s| s.to_string()).collect();
    }
    let mut files = var_words(ctx, "@PASSWORDFILES");
    if files.is_empty() {
        files = DEFAULT_PASS_FILES.iter().map(|s| s.to_string()).collect();
    }
    for word in extra {
        if word.ends_with('/') {
            dirs.push(word.clone());
        } else {
            files.push(word.trim_start_matches('/').to_string());
        }
    }

    let mut out = Vec::new();
    out.extend(dirs.iter().flat_map(|dir| {
        files
            .iter()
            .map(move |file| format!("{}{}", dir_slash(dir), file))
    }));
    // The remaining extensions are appended in one block per extension. CGI
    // wrapped variants from the Perl passchecks() are omitted: 2000 requests
    // are already exhausted by the primary set, so they could never fire.
    for ext in PASS_FILE_EXTS {
        for dir in &dirs {
            for file in &files {
                out.push(format!("{}{}.{ext}", dir_slash(dir), file));
            }
        }
    }
    out
}

fn directory_paths(extra: &[String]) -> Vec<String> {
    let mut names: Vec<String> = DEFAULT_DIRS.iter().map(|s| s.to_string()).collect();
    names.extend(extra.iter().map(|word| word.trim_matches('/').to_string()));
    names
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(|name| format!("/{name}/"))
        .collect()
}

fn cgi_script_paths(ctx: &Ctx<'_>, extra: &[String]) -> Vec<String> {
    let mut names = var_words(ctx, "@SHELLSHOCK");
    if names.is_empty() {
        names = DEFAULT_CGI_SCRIPTS.iter().map(|s| s.to_string()).collect();
    }
    names.extend(
        extra
            .iter()
            .map(|word| word.trim_start_matches('/').to_string()),
    );

    let dirs = prioritized_cgi_dirs(ctx);
    let mut out = Vec::new();
    for dir in &dirs {
        for name in &names {
            out.push(format!("{dir}{}", name.trim_start_matches('/')));
        }
    }
    for name in &names {
        out.push(format!("/{}", name.trim_start_matches('/')));
    }
    out
}

fn cgi_dir_paths(ctx: &Ctx<'_>, extra: &[String]) -> Vec<String> {
    let mut names: Vec<String> = DEFAULT_CGI_DIRS.iter().map(|s| s.to_string()).collect();
    names.extend(extra.iter().map(|word| word.trim_matches('/').to_string()));
    // Directories already forced/discovered by the scan are worth guessing too.
    for dir in prioritized_cgi_dirs(ctx) {
        names.push(dir.trim_matches('/').to_string());
    }
    let mut seen = HashSet::new();
    names
        .into_iter()
        .filter(|name| !name.is_empty() && seen.insert(name.to_ascii_lowercase()))
        .map(|name| format!("/{name}/"))
        .collect()
}

fn random_token(len: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

struct Mutator<'a, 'b> {
    ctx: &'a Ctx<'b>,
    items: Vec<Item>,
    /// Paths already requested (or already reported); keeps every candidate
    /// and every finding unique and implements "stop when already found".
    probed: HashSet<String>,
    fired: usize,
    /// Absolute request ceiling for the mode currently running, so `-mutate
    /// all` cannot let the password-file dictionary starve the other modes.
    limit: usize,
    /// Body of a random 200 path, if the server fakes success pages.
    soft404: Option<String>,
    extra: HashMap<String, Vec<String>>,
}

impl<'a, 'b> Mutator<'a, 'b> {
    fn new(ctx: &'a Ctx<'b>) -> Self {
        Self {
            ctx,
            items: Vec::new(),
            probed: HashSet::new(),
            fired: 0,
            limit: MAX_REQUESTS,
            soft404: None,
            extra: load_extra(ctx.opts.mutate_options.as_deref()),
        }
    }

    fn extra_words(&self, keys: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        for key in keys {
            if let Some(words) = self.extra.get(*key) {
                out.extend(words.iter().cloned());
            }
        }
        out
    }

    /// One random path to detect "200 for everything" servers, exactly like the
    /// tests plugin's soft-404 guard.
    async fn probe_soft404(&mut self) {
        if self.fired >= MAX_REQUESTS {
            return;
        }
        let uri = format!("/rnikto-mutate-{}.html", random_token(10));
        self.fired += 1;
        if let Some(response) = self.ctx.get(&uri).await {
            if response.status == 200 {
                self.soft404 = Some(response.body);
            }
        }
    }

    /// Fire the candidates (bounded by the remaining budget), at most
    /// `MAX_IN_FLIGHT` at a time, and report accepted status codes.
    async fn probe(&mut self, candidates: Vec<String>, method: &str, accept: &[u16], name: &str) {
        let mut todo: Vec<String> = Vec::new();
        for candidate in candidates {
            if self.fired + todo.len() >= self.limit {
                break;
            }
            let uri = normalize_path(&candidate);
            if uri.is_empty() || !self.probed.insert(uri.clone()) {
                continue;
            }
            todo.push(uri);
        }

        let width = self.ctx.opts.concurrency.clamp(1, MAX_IN_FLIGHT);
        let ctx = self.ctx;
        for chunk in todo.chunks(width) {
            let requests = chunk.iter().map(|uri| {
                let uri = uri.clone();
                async move {
                    if method.eq_ignore_ascii_case("HEAD") {
                        ctx.request("HEAD", &uri, &[], "").await
                    } else {
                        ctx.get(&uri).await
                    }
                }
            });
            let responses = futures::future::join_all(requests).await;
            self.fired += chunk.len();
            for (uri, response) in chunk.iter().zip(responses) {
                self.evaluate(uri, method, response, accept, name);
            }
        }
    }

    fn evaluate(
        &mut self,
        uri: &str,
        method: &str,
        response: Option<Response>,
        accept: &[u16],
        name: &str,
    ) {
        let Some(response) = response else { return };
        if !accept.contains(&response.status) {
            return;
        }
        // A soft 404 answers 200 to anything; only a different body is a hit.
        if response.status == 200 {
            if let Some(probe) = &self.soft404 {
                if &response.body == probe {
                    return;
                }
            }
        }
        self.items.push(Item::new(
            MUTATION_ID,
            method,
            uri,
            format!("{uri}: file found during {name} mutation"),
            "",
        ));
    }

    /// nikto_apacheusers.plugin: only enumerate after `/~bin` answers
    /// "Forbidden" while a random `/~name` does not.
    async fn apache_users(&mut self, extra: &[String]) {
        if self.fired + 2 > self.limit {
            return;
        }
        self.fired += 1;
        let Some(known) = self.ctx.get("/~bin").await else {
            return;
        };
        if !known.body.to_ascii_lowercase().contains("forbidden") {
            return;
        }
        self.fired += 1;
        let random_uri = format!("/~{}", random_token(8));
        let Some(random) = self.ctx.get(&random_uri).await else {
            return;
        };
        if random.body.to_ascii_lowercase().contains("forbidden") {
            return;
        }

        let mut users = var_words(self.ctx, "@USERS");
        if users.is_empty() {
            users = [
                "admin", "bin", "ftp", "guest", "nobody", "operator", "root", "test", "web", "www",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
        }
        users.extend(
            extra
                .iter()
                .map(|word| word.trim_start_matches('~').to_string()),
        );

        let paths = users
            .into_iter()
            .filter(|user| !user.is_empty())
            .map(|user| format!("/~{user}"))
            .collect();
        self.probe(paths, "HEAD", &[200, 301, 302, 403], "apacheusers")
            .await;
    }
}

/// Run the selected mutation modes against the scan's target.
pub async fn scan(ctx: &Ctx<'_>) -> Vec<Item> {
    let Some(raw) = ctx.opts.mutate.as_deref() else {
        return Vec::new();
    };
    let mut modes = parse_modes(raw);
    if modes.is_empty() || plugin_disabled(ctx.opts.plugins.as_deref(), "mutate") {
        return Vec::new();
    }
    // Modes 1/2/3/5 are the mutation half of the `tests` plugin; mode 4 is the
    // `apacheusers` plugin. Honour negated plugin selections.
    let tests_off = plugin_disabled(ctx.opts.plugins.as_deref(), "tests");
    let apache_off = plugin_disabled(ctx.opts.plugins.as_deref(), "apacheusers");
    modes.retain(|mode| !(*mode == 4 && apache_off) && !(*mode != 4 && tests_off));
    if modes.is_empty() {
        return Vec::new();
    }

    let mut mutator = Mutator::new(ctx);
    mutator.probe_soft404().await;

    let mode_count = modes.len();
    for (index, mode) in modes.into_iter().enumerate() {
        if mutator.fired >= MAX_REQUESTS {
            break;
        }
        // Split what is left evenly across the modes still to run.
        let remaining = MAX_REQUESTS.saturating_sub(mutator.fired);
        let modes_left = mode_count - index;
        mutator.limit = mutator.fired + remaining / modes_left.max(1);
        match mode {
            1 => {
                let words = mutator.extra_words(&["passfiles", "passwords", "files"]);
                let paths = password_file_paths(ctx, &words);
                mutator.probe(paths, "GET", &[200], "passfiles").await;
            }
            2 => {
                let words = mutator.extra_words(&["dirs", "directories"]);
                let paths = directory_paths(&words);
                mutator
                    .probe(paths, "GET", &[200, 301, 302, 403], "directories")
                    .await;
            }
            3 => {
                let words = mutator.extra_words(&["cgi", "cgis"]);
                let paths = cgi_script_paths(ctx, &words);
                mutator.probe(paths, "GET", &[200], "cgi").await;
            }
            4 => {
                let words = mutator.extra_words(&["users", "apacheusers"]);
                mutator.apache_users(&words).await;
            }
            5 => {
                let words = mutator.extra_words(&["cgidirs", "cgidirectories"]);
                let paths = cgi_dir_paths(ctx, &words);
                mutator
                    .probe(paths, "GET", &[200, 301, 302, 403], "cgidirs")
                    .await;
            }
            _ => {}
        }
    }

    mutator.items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_all_and_combinations() {
        assert_eq!(parse_modes("all"), vec![1, 2, 3, 4, 5]);
        assert_eq!(parse_modes("6"), vec![1, 2, 3, 4, 5]);
        assert_eq!(parse_modes("13"), vec![1, 3]);
        assert_eq!(parse_modes("31"), vec![1, 3]);
        assert_eq!(parse_modes("4"), vec![4]);
        assert_eq!(parse_modes("1,2,3"), vec![1, 2, 3]);
        assert_eq!(parse_modes("1;3"), vec![1, 3]);
        assert!(parse_modes("").is_empty());
        assert!(parse_modes("9").is_empty());
    }

    #[test]
    fn mutate_specs_carry_file_key_and_value() {
        let specs = parse_mutate_specs("users.txt:users=admin;dirs.txt:dirs=/tmp/dirs");
        assert_eq!(specs.len(), 2);
        assert_eq!(
            specs[0],
            MutateSpec {
                file: "users.txt".to_string(),
                key: "users".to_string(),
                value: "admin".to_string(),
            }
        );
        assert_eq!(specs[1].key, "dirs");
        assert_eq!(specs[1].value, "/tmp/dirs");
        assert!(parse_mutate_specs("no-colon-here").is_empty());
    }

    #[test]
    fn paths_are_normalized() {
        assert_eq!(normalize_path("admin/"), "/admin/");
        assert_eq!(normalize_path("//cgi-bin//test.cgi"), "/cgi-bin/test.cgi");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(dir_slash("cgi-bin"), "/cgi-bin/");
    }
}
