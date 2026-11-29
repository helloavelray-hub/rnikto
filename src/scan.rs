use crate::checks::Checks;
use crate::db::{Databases, Test};
use crate::dsl::Dsl;
use crate::expand::expand;
use crate::http::HttpClient;
use crate::model::{Item, Response, ScanReport};
use crate::plugins;
use anyhow::{Context, Result};
use futures::stream::{self, StreamExt};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub ip: String,
    pub port: u16,
    pub scheme: String,
}

impl Target {
    pub fn resolve(host: &str, port: Option<u16>, ssl: bool) -> Result<Self> {
        let scheme = if ssl { "https" } else { "http" };
        let port = port.unwrap_or(if ssl { 443 } else { 80 });
        // Prefer IPv4 for reporting and @IP expansion; fall back to whatever
        // the resolver returned so IPv6-only hosts still work.
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .with_context(|| format!("cannot resolve {host}"))?
            .collect();
        let ip = addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| host.to_string());
        Ok(Self {
            host: host.to_string(),
            ip,
            port,
            scheme: scheme.to_string(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub concurrency: usize,
    pub timeout: Duration,
    pub tuning: Option<String>,
    pub ids: Option<Vec<String>>,
    pub useragent: Option<String>,
    pub vhost: Option<String>,
    pub cgidirs: Option<String>,
    pub follow_redirects: bool,
    /// `user:pass` for the auth plugin (Nikto's `-id`).
    pub auth: Option<String>,
    /// Nikto `-mutate` modes, e.g. "1", "34", "all".
    pub mutate: Option<String>,
    /// Extra mutation dictionaries (`-mutate-options`).
    pub mutate_options: Option<String>,
    /// IDS evasion modes, e.g. "1", "123".
    pub evasion: Option<String>,
    /// Plugin selection, Nikto syntax: "springboot,-auth".
    pub plugins: Option<String>,
    /// Print a progress counter to stderr while requests are in flight.
    pub progress: bool,
    /// Abort remaining work after this long.
    pub maxtime: Option<Duration>,
    /// Minimum spacing between request starts.
    pub pause: Duration,
    /// Cookie header value injected into every request.
    pub cookies: Option<String>,
    /// Extra headers ("Name: value" raw) injected into every request.
    pub add_headers: Vec<String>,
    /// HTTP proxy URL for every request.
    pub proxy: Option<String>,
    /// Only scan this one URI (Nikto -Single).
    pub single: Option<String>,
    /// Nikto -Display flags (V, 1, 2, 3, 4).
    pub display: Option<String>,
    /// Requests/second ceiling.
    pub rate: Option<f64>,
    /// Prefix every request path.
    pub root: Option<String>,
    /// Retry transport errors N times.
    pub retries: u32,
    /// Persist cookies across requests.
    pub cookie_jar: bool,
}

struct CompiledTest {
    test: Test,
    dsl: Dsl,
}

struct Job {
    test_index: usize,
    uri: String,
    method: String,
    headers: Vec<(String, String)>,
    body: String,
}

/// Nikto's tuning string: characters prefixed with "x" are excluded, the rest
/// are the only included categories (when any include is present).
fn tuning_allows(test_tuning: &str, tuning: &Option<String>) -> bool {
    let Some(tune) = tuning else { return true };
    let chars: Vec<char> = tune.chars().collect();
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    for (i, c) in chars.iter().enumerate() {
        if *c == 'x' || *c == 'X' {
            continue;
        }
        if i > 0 && (chars[i - 1] == 'x' || chars[i - 1] == 'X') {
            excludes.push(c.to_ascii_lowercase());
        } else {
            includes.push(c.to_ascii_lowercase());
        }
    }
    let hay = test_tuning.to_ascii_lowercase();
    let mut add = if includes.is_empty() && excludes.is_empty() {
        // "-Tuning x" means "no db_tests", only plugin checks.
        false
    } else if includes.is_empty() {
        true
    } else {
        includes.iter().any(|c| hay.contains(*c))
    };
    if excludes.iter().any(|c| hay.contains(*c)) {
        add = false;
    }
    add
}

fn id_allowed(id: &str, ids: &Option<Vec<String>>) -> bool {
    match ids {
        None => true,
        Some(list) => list.iter().any(|want| want == id),
    }
}

fn parse_headers(raw: &str) -> Vec<(String, String)> {
    if raw.is_empty() {
        return Vec::new();
    }
    crate::db::unescape_field(raw)
        .split("\r\n")
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() {
                return None;
            }
            Some((k.to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

pub async fn run(
    db: &Databases,
    db_dir: &std::path::Path,
    target: &Target,
    opts: &Options,
) -> Result<ScanReport> {
    let started = Instant::now();
    let rate = opts
        .rate
        .or_else(|| (!opts.pause.is_zero()).then(|| 1.0 / opts.pause.as_secs_f64().max(0.001)));
    let random_ua = if opts
        .evasion
        .as_deref()
        .map(|e| e.to_ascii_uppercase().contains('R'))
        .unwrap_or(false)
    {
        db.useragents.clone()
    } else {
        Vec::new()
    };
    let client = Arc::new(HttpClient::configured(
        &target.scheme,
        &target.host,
        target.port,
        crate::http::HttpConfig {
            follow_redirects: opts.follow_redirects,
            evasion: opts.evasion.clone().unwrap_or_default(),
            proxy: opts.proxy.clone(),
            root: opts.root.clone(),
            timeout: opts.timeout,
            retries: opts.retries,
            rate,
            cookie_jar: opts.cookie_jar,
            random_ua,
            user_agent_header: opts.useragent.as_ref().map(|_| "user-agent".to_string()),
        },
    )?);
    let ssl = target.scheme == "https";
    let checks_impl = Arc::new(Checks::new(db));

    let ua = opts
        .useragent
        .clone()
        .or_else(|| db.useragents.first().cloned())
        .unwrap_or_else(|| "Mozilla/5.00 (Nikto/2.6.1)".to_string());
    let mut base_headers = vec![
        ("user-agent".to_string(), ua),
        (
            "accept".to_string(),
            "text/html,application/xhtml+xml,*/*".to_string(),
        ),
    ];
    if let Some(vhost) = &opts.vhost {
        base_headers.push(("host".to_string(), vhost.clone()));
    }
    if let Some(cookies) = &opts.cookies {
        base_headers.push(("cookie".to_string(), cookies.clone()));
    }
    for raw in &opts.add_headers {
        if let Some((name, value)) = raw.split_once(':') {
            let name = name.trim();
            if !name.is_empty() {
                base_headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
            }
        }
    }

    // ---- recon ---------------------------------------------------------
    let root = client
        .fetch("GET", "/", &base_headers, "")
        .await
        .with_context(|| {
            format!(
                "cannot reach {}://{}:{}",
                target.scheme, target.host, target.port
            )
        })?;

    let mut items: Vec<Item> = Vec::new();
    items.extend(plugins::interesting_header_items(&root, "/"));
    items.extend(plugins::suggested_header_items(&root, "/", db));

    let server = root.header("server").unwrap_or("").to_string();
    let comps = plugins::banner_components(&server, root.header("x-powered-by"));
    items.extend(plugins::outdated_items(&comps, db));
    items.extend(plugins::server_msg_items(&server, db));
    // Postfetch checks on the root response first, so per-cookie/per-header
    // findings are attributed to "/" like Nikto's initial fetch.
    items.extend(checks_impl.response_items(&root, "/", ssl, &target.ip));

    // Dynamic (soft) 404 probe: a 200 page for a random path means the server
    // does not return real 404s, so matching on code alone is unreliable.
    let probe_path = format!("/rnikto-{}.html", random_token(10));
    let probe: Option<Response> = match client.fetch("GET", &probe_path, &base_headers, "").await {
        Ok(r) if r.status == 200 => Some(r),
        _ => None,
    };
    let probe_body = probe.as_ref().map(|p| p.body.clone());

    // ---- CGI directory discovery ---------------------------------------
    let mut variables = db.variables.clone();
    match opts.cgidirs.as_deref() {
        Some("all") => {}
        Some("none") => {
            variables.insert("@CGIDIRS".to_string(), String::new());
        }
        Some(list) if !list.is_empty() => {
            variables.insert("@CGIDIRS".to_string(), list.to_string());
        }
        _ => discover_cgi(&client, &base_headers, &mut variables).await,
    }

    // ---- compile db_tests ----------------------------------------------
    let mut compiled: Vec<CompiledTest> = Vec::new();
    let run_tests = crate::plugin::plugin_enabled(&opts.plugins, "tests");
    for test in &db.tests {
        if !run_tests {
            break;
        }
        if !tuning_allows(&test.tuning, &opts.tuning) || !id_allowed(&test.id, &opts.ids) {
            continue;
        }
        let Some(dsl) = Dsl::parse(&test.dsl) else {
            continue;
        };
        compiled.push(CompiledTest {
            test: test.clone(),
            dsl,
        });
    }

    let mut jobs: Vec<Job> = Vec::new();
    for (idx, ct) in compiled.iter().enumerate() {
        let mut uris = expand(&ct.test.uri, &variables, &target.ip, &target.host);
        if uris.is_empty() {
            continue;
        }
        if uris.len() > 1024 {
            uris.truncate(1024);
        }
        let headers = parse_headers(&ct.test.headers);
        let body = crate::db::unescape_field(&ct.test.data);
        for uri in uris {
            let uri = if uri.is_empty() { "/".to_string() } else { uri };
            jobs.push(Job {
                test_index: idx,
                uri,
                method: ct.test.method.clone(),
                headers: headers.clone(),
                body: body.clone(),
            });
        }
    }

    if let Some(only) = &opts.single {
        let only = if only.starts_with('/') {
            only.clone()
        } else {
            format!("/{only}")
        };
        jobs.retain(|job| job.uri.eq_ignore_ascii_case(&only));
    }
    let total_requests = jobs.len();
    let concurrency = opts.concurrency.max(1);
    let single_mode = opts.single.is_some();
    let target_ip = target.ip.clone();

    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Mutex::new(Instant::now()));
    // --rate already spaces request starts globally; applying --Pause as well
    // would throttle twice.
    let pause = if rate.is_some() {
        Duration::ZERO
    } else {
        opts.pause
    };
    let ticker = if opts.progress {
        let done = Arc::clone(&done);
        Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                eprintln!(
                    "\r+ {} requests sent",
                    done.load(std::sync::atomic::Ordering::Relaxed)
                );
            }
        }))
    } else {
        None
    };

    // ---- fire -----------------------------------------------------------
    let stream = stream::iter(jobs.into_iter().map(|job| {
        let client = Arc::clone(&client);
        let checks_impl = Arc::clone(&checks_impl);
        let done = Arc::clone(&done);
        let gate = Arc::clone(&gate);
        let display = opts.display.clone();
        let ct = &compiled[job.test_index];
        let base_headers = base_headers.clone();
        let probe_body = probe_body.clone();
        let target_ip = target_ip.clone();
        async move {
            if !pause.is_zero() {
                let mut slot = gate.lock().await;
                let now = Instant::now();
                if *slot > now {
                    tokio::time::sleep(*slot - now).await;
                }
                *slot = Instant::now() + pause;
            }
            let mut headers = base_headers;
            headers.extend(job.headers);
            let result = client
                .fetch(&job.method, &job.uri, &headers, &job.body)
                .await;
            done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let (Ok(resp), Some(flags)) = (&result, display.as_ref()) {
                let show = |flag: char| flags.contains(flag);
                if show('V') || show('4') {
                    println!("+ {} {}", job.method, job.uri);
                }
                if show('1') && (300..400).contains(&resp.status) {
                    if let Some(location) = resp.header("location") {
                        println!("+ {} {} -> {}", job.method, job.uri, location);
                    }
                }
                if show('2') && !resp.cookies.is_empty() {
                    for (name, value) in &resp.cookies {
                        println!("+ cookie {name}={value} ({})", job.uri);
                    }
                }
                if show('3') && resp.status == 200 {
                    println!("+ 200 {}", job.uri);
                }
            }
            match result {
                Ok(resp) => {
                    let mut out = checks_impl.response_items(&resp, &job.uri, ssl, &target_ip);
                    if ct.dsl.evaluate(&resp) {
                        let suppressed = resp.status == 200
                            && !ct.dsl.requires_body_match()
                            && probe_body
                                .as_ref()
                                .map(|p| &resp.body == p)
                                .unwrap_or(false);
                        if !suppressed {
                            out.push(Item::new(
                                &ct.test.id,
                                &job.method,
                                &job.uri,
                                format!("{}: {}", job.uri, ct.test.message),
                                &ct.test.references,
                            ));
                        }
                    }
                    (false, out)
                }
                Err(_) => (true, Vec::new()),
            }
        }
    }))
    .buffer_unordered(concurrency);

    let deadline = opts
        .maxtime
        .map(|d| tokio::time::Instant::now() + d)
        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400 * 365));
    let results: Vec<(bool, Vec<Item>)> = {
        let mut limited = Box::pin(stream.take_until(tokio::time::sleep_until(deadline)));
        let mut out = Vec::new();
        while let Some(v) = limited.next().await {
            out.push(v);
        }
        out
    };
    let truncated = results.len() < total_requests;
    if truncated {
        eprintln!(
            "+ maxtime reached: {}/{} requests sent",
            results.len(),
            total_requests
        );
    }

    if let Some(t) = ticker {
        t.abort();
        if opts.progress {
            eprintln!(
                "\r+ {}/{} requests done",
                done.load(std::sync::atomic::Ordering::Relaxed),
                total_requests
            );
        }
    }

    let mut errors = 0usize;
    for (err, batch) in results {
        if err {
            errors += 1;
        }
        items.extend(batch);
    }

    // ---- plugins --------------------------------------------------------
    use crate::plugin::plugin_enabled;
    if !single_mode && plugin_enabled(&opts.plugins, "robots") {
        items.extend(crate::checks::robots(&client, &base_headers, probe_body.as_deref()).await);
    }
    if !single_mode && plugin_enabled(&opts.plugins, "options") {
        items.extend(crate::checks::options(&client, &base_headers, db).await);
    }
    if !single_mode && plugin_enabled(&opts.plugins, "multiple_index") {
        items.extend(crate::checks::multiple_index(&client, &base_headers, db).await);
    }
    if !single_mode && plugin_enabled(&opts.plugins, "favicon") {
        items.extend(crate::checks::favicon(&client, &base_headers, &checks_impl).await);
    }
    let cgidirs = variables.get("@CGIDIRS").cloned().unwrap_or_default();
    if !single_mode && plugin_enabled(&opts.plugins, "shellshock") {
        items.extend(crate::checks::shellshock(&client, &base_headers, &cgidirs).await);
    }
    if !single_mode && plugin_enabled(&opts.plugins, "put_del_test") {
        put_delete_check(&client, &base_headers, &mut items).await;
    }

    // ---- optional plugin modules ---------------------------------------
    let ctx = crate::plugin::Ctx {
        client: &client,
        base_headers: &base_headers,
        db,
        db_dir,
        target,
        opts,
        ssl,
        cgidirs: &cgidirs,
        probe_body: probe_body.as_deref(),
    };
    if !single_mode {
        items.extend(crate::ssl::scan(target, opts.timeout).await);
        items.extend(crate::auth::scan(&ctx).await);
        items.extend(crate::extra::scan(&ctx).await);
        items.extend(crate::mutations::scan(&ctx).await);
    }

    // ---- dedupe and stabilise ------------------------------------------
    dedupe_semantic(&mut items);
    let mut seen = std::collections::HashSet::new();
    items.retain(|i| seen.insert((i.uri.clone(), i.message.clone(), i.method.clone())));
    items.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.uri.cmp(&b.uri))
            .then_with(|| a.message.cmp(&b.message))
    });

    Ok(ScanReport {
        host: target.host.clone(),
        ip: target.ip.clone(),
        port: target.port,
        server,
        items,
        requests: client.count().max(total_requests),
        errors,
        elapsed: started.elapsed(),
        truncated,
    })
}

/// Nikto keeps per-cookie and per-header "already reported" maps, so a finding
/// appears once per cookie/header name rather than once per response URI.
fn dedupe_semantic(items: &mut Vec<Item>) {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    items.retain(|item| {
        let key = match item.id.as_str() {
            "000029" | "999961" | "999991" => {
                let name = item
                    .message
                    .split("Cookie ")
                    .nth(1)
                    .and_then(|r| r.split(' ').next())
                    .unwrap_or("");
                format!("cookie:{}:{}", item.id, name)
            }
            "999100" => {
                let name = item
                    .message
                    .split("Uncommon header(s) '")
                    .nth(1)
                    .and_then(|r| r.split('\'').next())
                    .unwrap_or("");
                format!("header:{}", name)
            }
            // Header-presence findings are reported once per header name.
            "000427" | "999104" | "011799" | "999971" => format!("present:{}", item.id),
            // Content search is matched once per (URI, test).
            id if ("750500".."760000").contains(&id) => {
                format!("cs:{}:{}", item.id, item.uri)
            }
            _ => return true,
        };
        seen.insert(key)
    });
}

fn random_token(n: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

async fn discover_cgi(
    client: &Arc<HttpClient>,
    headers: &[(String, String)],
    vars: &mut std::collections::HashMap<String, String>,
) {
    let raw = vars.get("@CGIDIRS").cloned().unwrap_or_default();
    let dirs: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
    if dirs.is_empty() {
        return;
    }
    let probes = dirs.iter().map(|dir| {
        let client = Arc::clone(client);
        let headers = headers.to_vec();
        let dir = dir.clone();
        async move {
            match client.fetch("GET", &dir, &headers, "").await {
                Ok(r) => {
                    let index_page = r.status == 200 && {
                        let b = r.body.to_ascii_lowercase();
                        b.contains("index of /") || b.contains("directory listing")
                    };
                    matches!(r.status, 401 | 403 | 405) || index_page
                }
                Err(_) => false,
            }
        }
    });
    let found = futures::future::join_all(probes).await;
    let kept: Vec<String> = dirs
        .into_iter()
        .zip(found)
        .filter(|(_, ok)| *ok)
        .map(|(d, _)| d)
        .collect();
    vars.insert("@CGIDIRS".to_string(), kept.join(" "));
}

/// nikto_put_del_test.plugin: upload a marker file, read it back, then delete.
async fn put_delete_check(
    client: &Arc<HttpClient>,
    headers: &[(String, String)],
    items: &mut Vec<Item>,
) {
    const MARKER: &str = "This was a Nikto test";
    let uri = format!("/nikto-test-{}.html", random_token(8));

    let Ok(put) = client.fetch("PUT", &uri, headers, MARKER).await else {
        return;
    };
    if !matches!(put.status, 200 | 201 | 204) {
        return;
    }
    let Ok(get) = client.fetch("GET", &uri, headers, "").await else {
        return;
    };
    if !get.body.contains(MARKER) {
        return;
    }
    items.push(Item::new(
        "999995",
        "PUT",
        &uri,
        format!("{uri}: HTTP method 'PUT' allows clients to save files on the web server."),
        "https://portswigger.net/kb/issues/00100900_http-put-method-is-enabled",
    ));

    let Ok(del) = client.fetch("DELETE", &uri, headers, "").await else {
        return;
    };
    if !matches!(del.status, 200 | 204) {
        return;
    }
    if let Ok(after) = client.fetch("GET", &uri, headers, "").await {
        if !after.body.contains(MARKER) {
            items.push(Item::new(
                "999994",
                "DELETE",
                &uri,
                format!(
                    "{uri}: HTTP method 'DELETE' allows clients to delete files on the web server."
                ),
                "https://cwe.mitre.org/data/definitions/650.html",
            ));
        }
    }
}
