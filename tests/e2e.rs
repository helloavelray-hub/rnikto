//! End-to-end tests for the plugins that previously only had unit tests.
//!
//! Each test starts a small stdlib-only Python fixture on an ephemeral
//! loopback port, waits for it to accept connections, runs the real binary
//! against it and asserts on specific finding IDs. The fixtures live in
//! `tests/fixtures/`; `tls_server.py` uses the checked-in self-signed
//! `tls_server.pem` / `tls_key.pem` pair (CN=localhost, 20 year validity).
//!
//! Tests skip cleanly when `python3` or loopback listeners are unavailable.
//! They never use fixed ports or fixed total-finding counts.

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rnikto"))
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("failed to execute rnikto")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_has(text: &str, needle: &str) {
    assert!(
        text.contains(needle),
        "expected {needle:?} in scan output:\n{text}"
    );
}

fn assert_lacks(text: &str, needle: &str) {
    assert!(
        !text.contains(needle),
        "did not expect {needle:?} in scan output:\n{text}"
    );
}

/// Run a scan that must exit successfully and return its text report.
fn scan(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "rnikto failed with {:?}:\n{}",
        output.status.code(),
        stderr(&output)
    );
    stdout(&output)
}

/// Minimal self-cleaning temporary directory, std-only.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rnikto-e2e-{}-{tag}-{seq}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A row that can never match (status 999 is not valid HTTP), present only
/// because `Databases::load` refuses a `db_tests` file with no tests at all.
const PLACEHOLDER_TEST: &str =
    "\"995000\",\"\",\"1\",\"/__rnikto_e2e_placeholder__\",\"GET\",\"CODE:999\",\"placeholder\",\"\",\"\"\n";

/// The databases `Databases::load` opens unconditionally, plus caller-supplied
/// `db_tests` rows. Optional databases are omitted on purpose so the fixtures
/// never depend on the shipped Nikto corpus.
fn write_databases(dir: &Path, db_tests: &str) {
    fs::create_dir_all(dir).expect("create database directory");
    for name in [
        "db_variables",
        "db_useragents",
        "db_outdated",
        "db_server_msgs",
    ] {
        fs::write(dir.join(name), "").expect("write empty database file");
    }
    let content = format!("{PLACEHOLDER_TEST}{db_tests}");
    fs::write(dir.join("db_tests"), content).expect("write fake db_tests");
}

fn path_string(path: &Path) -> String {
    path.to_str().expect("utf-8 path").to_string()
}

/// A Python fixture process. Dropping it kills the child, so an assertion
/// failure cannot leak a listener into the rest of the suite.
struct Fixture {
    child: Child,
    port: u16,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn fixture_script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// Start `python3 tests/fixtures/<name> <ephemeral-port>` and wait until it
/// accepts a TCP connection. Returns `None` only when the environment cannot
/// run the fixture at all (no `python3`, loopback binding forbidden).
fn spawn_fixture(name: &str) -> Option<Fixture> {
    if !python3_available() {
        return None;
    }
    let script = fixture_script(name);
    let mut last_error = String::new();

    // A port picked by binding then closing can, very rarely, be taken by
    // another process before Python binds it. Retry on early exit.
    for _ in 0..3 {
        let listener = match TcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener,
            Err(_) => return None,
        };
        let port = listener.local_addr().ok()?.port();
        drop(listener);

        let mut child = match Command::new("python3")
            .arg(&script)
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                last_error = format!("cannot start python3: {err}");
                continue;
            }
        };

        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok() {
                return Some(Fixture { child, port });
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    last_error = format!("fixture {name} exited before listening ({status})");
                    break;
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    last_error = format!("cannot poll fixture {name}: {err}");
                    break;
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("fixture {name} did not listen on 127.0.0.1:{port} within 10s");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    panic!("fixture {name} could not be started: {last_error}");
}

/// Shared arguments for the auth plugin scans. `--Plugins tests` keeps the
/// unrelated extra plugins (sitefiles, apacheusers, ...) out of the run;
/// `--Tuning x` drops the database tests, and the auth plugin is independent
/// of both.
fn scan_auth(port: u16, db: &str, credentials: Option<&str>) -> String {
    let port = port.to_string();
    let mut args = vec![
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        db,
        "--Plugins",
        "tests",
        "--Tuning",
        "x",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ];
    if let Some(creds) = credentials {
        args.push("-i");
        args.push(creds);
    }
    scan(&args)
}

#[test]
fn ssl_plugin_reports_certificate_info_and_hostname_mismatch() {
    let Some(server) = spawn_fixture("tls_server.py") else {
        eprintln!("skipping ssl plugin test: python3 or loopback listeners unavailable");
        return;
    };
    let tmp = TempDir::new("tls");
    write_databases(tmp.path(), "");
    let db = path_string(tmp.path());
    let port = server.port.to_string();

    let text = scan(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--ssl",
        "--db",
        &db,
        "--Plugins",
        "tests",
        "--Tuning",
        "x",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ]);

    // The SSL information row is emitted for every successful handshake.
    assert_has(&text, "[000137]");
    assert_has(&text, "SSL/TLS Information");
    assert_has(&text, "CN: localhost");
    // The certificate is valid for localhost only, and the scan targets the
    // literal address, so the hostname must not match.
    assert_has(&text, "[999993]");
    assert_has(&text, "does not match certificate names");
    // The checked-in certificate is valid for 20 years, so the near-expiry
    // warning must not fire. (No assertion on "not yet valid": that depends on
    // the machine clock relative to certificate generation time.)
    assert_lacks(&text, "[999957]");
}

#[test]
fn basic_auth_plugin_reports_realm_and_success() {
    let Some(server) = spawn_fixture("basic_auth_server.py") else {
        eprintln!("skipping basic auth test: python3 or loopback listeners unavailable");
        return;
    };
    let tmp = TempDir::new("basic-auth");
    write_databases(tmp.path(), "");
    let db = path_string(tmp.path());

    // The auth plugin is opt-in: without `-i` it performs no probes at all.
    let anonymous = scan_auth(server.port, &db, None);
    assert_lacks(&anonymous, "[700500]");
    assert_lacks(&anonymous, "Requires Authentication");

    // Supplied-but-wrong credentials still surface the advertised realm.
    let wrong = scan_auth(server.port, &db, Some("user:wrong"));
    assert_has(&wrong, "[700500]");
    assert_has(
        &wrong,
        "Requires Authentication for realm 'e2e' (basic authentication)",
    );
    assert_lacks(&wrong, "Successfully authenticated");

    let ok = scan_auth(server.port, &db, Some("user:pass"));
    assert_has(&ok, "[700500]");
    assert_has(
        &ok,
        "Requires Authentication for realm 'e2e' (basic authentication)",
    );
    assert_has(
        &ok,
        "Successfully authenticated to realm 'e2e' with user-supplied credentials.",
    );
}

#[test]
fn digest_auth_plugin_reports_realm_and_success() {
    let Some(server) = spawn_fixture("digest_auth_server.py") else {
        eprintln!("skipping digest auth test: python3 or loopback listeners unavailable");
        return;
    };
    let tmp = TempDir::new("digest-auth");
    write_databases(tmp.path(), "");
    let db = path_string(tmp.path());

    let wrong = scan_auth(server.port, &db, Some("user:wrong"));
    assert_has(
        &wrong,
        "Requires Authentication for realm 'e2e' (digest authentication)",
    );
    assert_lacks(&wrong, "Successfully authenticated");

    let ok = scan_auth(server.port, &db, Some("user:pass"));
    assert_has(
        &ok,
        "Requires Authentication for realm 'e2e' (digest authentication)",
    );
    assert_has(
        &ok,
        "Successfully authenticated to realm 'e2e' with user-supplied credentials.",
    );
}

#[test]
fn springboot_plugin_reports_actuator_findings() {
    let Some(server) = spawn_fixture("springboot_server.py") else {
        eprintln!("skipping springboot test: python3 or loopback listeners unavailable");
        return;
    };
    let tmp = TempDir::new("springboot");
    write_databases(tmp.path(), "");
    let db = path_string(tmp.path());
    let port = server.port.to_string();

    let text = scan(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        &db,
        "--Plugins",
        "springboot",
        "--Tuning",
        "x",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ]);

    assert_has(&text, "[750001]");
    assert_has(
        &text,
        "Spring Boot Actuator endpoint discovered via /actuator _links",
    );
    assert_has(&text, "[750002]");
    assert_has(
        &text,
        "/actuator/health: Spring Boot Actuator health endpoint exposed",
    );
    assert_has(&text, "[750003]");
    assert_has(&text, "build version: 3.2.1");
    assert_has(&text, "[750004]");
    assert_has(
        &text,
        "/actuator/env: Spring Boot Actuator endpoint exposed (valid JSON response)",
    );
}

#[test]
fn cookie_checks_report_attributes_and_cookies_flag_unlocks_admin() {
    let Some(server) = spawn_fixture("cookie_server.py") else {
        eprintln!("skipping cookie test: python3 or loopback listeners unavailable");
        return;
    };
    let tmp = TempDir::new("cookies");
    // Only /admin is in the database, so `-Single /admin` isolates the check.
    write_databases(
        tmp.path(),
        "\"995010\",\"\",\"1\",\"/admin\",\"GET\",\"CODE:200\",\"admin page is reachable\",\"\",\"\"\n",
    );
    let db = path_string(tmp.path());
    let port = server.port.to_string();

    // The root response sets a cookie without HttpOnly; the postfetch check
    // must report it even with every plugin and database test disabled.
    let root = scan(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        &db,
        "--Plugins",
        "tests",
        "--Tuning",
        "x",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ]);
    assert_has(&root, "[000029]");
    assert_has(&root, "Cookie session created without the httponly flag");

    // Without a cookie jar the scan sends no cookie, /admin stays 403, and
    // the CODE:200 test does not fire.
    let anonymous = scan(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        &db,
        "--Single",
        "/admin",
        "--test-id",
        "995010",
        "--Plugins",
        "tests",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ]);
    assert_lacks(&anonymous, "[995010]");

    // The recon fetch of `/` stores the session cookie in the jar; every later
    // request, including the single `/admin` job, must carry it.
    let with_jar = scan(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        &db,
        "--Single",
        "/admin",
        "--test-id",
        "995010",
        "--cookie-jar",
        "--Plugins",
        "tests",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ]);
    assert_has(&with_jar, "[995010]");
    assert_has(&with_jar, "admin page is reachable");

    // An explicit Cookie header works too, without the jar.
    let with_cookie = scan(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        &db,
        "--Single",
        "/admin",
        "--test-id",
        "995010",
        "--cookies",
        "session=e2e-session",
        "--Plugins",
        "tests",
        "--timeout",
        "5",
        "--concurrency",
        "8",
        "--maxtime",
        "20",
    ]);
    assert_has(&with_cookie, "[995010]");
    assert_has(&with_cookie, "admin page is reachable");
}
