//! End-to-end tests for the `rnikto` binary.
//!
//! These are deliberately dependency-free: the binary is located through
//! `CARGO_BIN_EXE_rnikto` and the one network test uses a `std::net` fixture
//! server. Tests that need the real Nikto databases are not here; the CI
//! smoke test in `.github/workflows/ci.yml` clones Nikto and exercises those.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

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

/// Minimal self-cleaning temporary directory, so the tests stay std-only.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rnikto-cli-{}-{tag}-{seq}", std::process::id()));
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

/// A database small enough to load instantly. Every file `Databases::load`
/// opens unconditionally must exist; the optional ones are omitted on purpose.
fn write_fake_databases(dir: &Path) {
    for name in [
        "db_variables",
        "db_useragents",
        "db_outdated",
        "db_server_msgs",
    ] {
        fs::write(dir.join(name), "").expect("write empty database file");
    }
    let tests = concat!(
        "\"995001\",\"\",\"1\",\"/\",\"GET\",\"CODE:200\",\"fixture marker one\",\"\",\"\"\n",
        "\"995002\",\"\",\"1\",\"/\",\"GET\",\"CODE:200\",\"fixture marker two\",\"\",\"\"\n",
    );
    fs::write(dir.join("db_tests"), tests).expect("write fake db_tests");
}

/// One-connection-at-a-time HTTP fixture. `/` returns 200 so the test cases
/// match; everything else returns 404, which also keeps the random soft-404
/// probe from suppressing code-only matches. Returns `None` when the sandbox
/// forbids loopback listeners, so the caller can skip instead of failing.
fn spawn_fixture() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < 64 * 1024 {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let path: &[u8] = request.split(|b| *b == b' ').nth(1).unwrap_or(&b"/"[..]);
            let (status, body) = if path == b"/" {
                ("200 OK", "<html><title>fixture</title>ok</html>")
            } else {
                ("404 Not Found", "not found")
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    Some(port)
}

#[test]
fn help_flag_prints_usage_and_exits_zero() {
    let output = run(&["-H"]);
    assert!(output.status.success(), "-H failed: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Usage: rnikto -h <host>"), "{text}");
    assert!(text.contains("--db <dir>"), "{text}");
    assert!(stderr(&output).is_empty(), "unexpected stderr");
}

#[test]
fn version_flag_prints_version() {
    let output = run(&["--version"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.starts_with("rnikto "), "{text}");
    assert!(text.contains(env!("CARGO_PKG_VERSION")), "{text}");
}

#[test]
fn missing_host_prints_usage() {
    // The binary prints the usage block rather than starting a scan when no
    // target is given. Keep the exit status unconstrained beyond "no crash"
    // so a later decision to exit non-zero does not silently break this test.
    let output = run(&[]);
    assert!(
        output.status.success() || output.status.code() == Some(1),
        "unexpected status: {:?}",
        output.status.code()
    );
    assert!(
        stdout(&output).contains("Usage: rnikto"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn db_path_that_is_not_a_directory_is_rejected() {
    let tmp = TempDir::new("db");
    let file = tmp.path().join("not-a-directory");
    fs::write(&file, "not a database").expect("write file");

    let output = run(&[
        "-h",
        "127.0.0.1",
        "--db",
        file.to_str().expect("utf-8 path"),
    ]);
    assert!(!output.status.success(), "--db accepted a regular file");
    let err = stderr(&output);
    assert!(err.contains("not a directory"), "{err}");
    assert!(err.contains("--db"), "{err}");
}

#[test]
fn invalid_port_is_rejected() {
    for bad in ["not-a-port", "70000"] {
        let output = run(&["-h", "127.0.0.1", "--port", bad, "--db", "/tmp"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "port {bad} should be a clap usage error: {}",
            stderr(&output)
        );
        let err = stderr(&output);
        assert!(err.contains("invalid value"), "port {bad}: {err}");
        assert!(err.contains("port"), "port {bad}: {err}");
    }
}

#[test]
fn test_id_requires_a_value() {
    let output = run(&["--test-id"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--test-id"), "{}", stderr(&output));
}

#[test]
fn scan_filters_test_ids_and_writes_report() {
    let tmp = TempDir::new("scan");
    let db = tmp.path().join("databases");
    fs::create_dir_all(&db).expect("create fake databases");
    write_fake_databases(&db);

    let Some(port) = spawn_fixture() else {
        eprintln!("skipping scan test: loopback listeners are not permitted here");
        return;
    };
    let port = port.to_string();
    let db_arg = db.to_str().expect("utf-8 db path");
    let both_report = tmp.path().join("both.txt");

    let both = run(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        db_arg,
        "--test-id",
        "995001,995002",
        "--concurrency",
        "8",
        "--timeout",
        "5",
        "-o",
        both_report.to_str().expect("utf-8 report path"),
    ]);
    assert!(both.status.success(), "{}", stderr(&both));
    assert!(stdout(&both).contains("items written"), "{}", stdout(&both));

    let rendered = fs::read_to_string(&both_report).expect("read text report");
    assert!(rendered.contains("[995001]"), "{rendered}");
    assert!(rendered.contains("[995002]"), "{rendered}");

    // A second scan with one ID proves the comma-separated list is actually
    // parsed and applied, not just accepted by clap. JSON output also covers
    // the alternative reporter path.
    let one_report = tmp.path().join("one.json");
    let one = run(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port,
        "--db",
        db_arg,
        "--test-id",
        "995002",
        "--concurrency",
        "8",
        "--timeout",
        "5",
        "-F",
        "json",
        "-o",
        one_report.to_str().expect("utf-8 report path"),
    ]);
    assert!(one.status.success(), "{}", stderr(&one));

    let json = fs::read_to_string(&one_report).expect("read json report");
    assert!(json.contains("\"id\": \"995002\""), "{json}");
    assert!(
        !json.contains("995001"),
        "filtered ID leaked into report: {json}"
    );
}

#[test]
fn list_plugins_prints_the_inventory() {
    let output = run(&["--list-plugins"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("ssl"), "{text}");
    assert!(text.contains("springboot"), "{text}");
    assert!(text.contains("put_del_test"), "{text}");
}

#[test]
fn completions_are_generated_and_bad_shells_fail() {
    let output = run(&["--completions", "bash"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("_rnikto"));

    let bad = run(&["--completions", "nope"]);
    assert!(!bad.status.success(), "unknown shell should fail");
    assert!(
        stderr(&bad).contains("unsupported shell"),
        "{}",
        stderr(&bad)
    );
}

#[test]
fn list_tests_prints_ids_from_the_database() {
    let dir = TempDir::new("list-tests");
    write_fake_databases(dir.path());
    let db = dir.path().to_str().unwrap().to_string();
    let output = run(&["--db", &db, "--list-tests"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("995001"), "{text}");
    assert!(text.contains("995002"), "{text}");
}

#[test]
fn sarif_report_is_valid_json_with_results() {
    let Some(port) = spawn_fixture() else {
        eprintln!("skipping: loopback listeners unavailable");
        return;
    };
    let dir = TempDir::new("sarif");
    write_fake_databases(dir.path());
    let db = dir.path().to_str().unwrap().to_string();
    let report = dir.path().join("report.sarif");
    let report_arg = report.to_str().unwrap().to_string();
    let port_arg = port.to_string();

    let output = run(&[
        "-h",
        "127.0.0.1",
        "-p",
        &port_arg,
        "--db",
        &db,
        "-F",
        "sarif",
        "-o",
        &report_arg,
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let text = fs::read_to_string(&report).expect("read sarif");
    assert!(text.contains("\"version\": \"2.1.0\""), "{text}");
    assert!(text.contains("995001"), "{text}");
    assert!(text.contains("\"results\""), "{text}");
}

#[test]
fn append_keeps_previous_reports() {
    let Some(port) = spawn_fixture() else {
        eprintln!("skipping: loopback listeners unavailable");
        return;
    };
    let dir = TempDir::new("append");
    write_fake_databases(dir.path());
    let db = dir.path().to_str().unwrap().to_string();
    let report = dir.path().join("report.txt");
    let report_arg = report.to_str().unwrap().to_string();
    let port_arg = port.to_string();
    for _ in 0..2 {
        let output = run(&[
            "-h",
            "127.0.0.1",
            "-p",
            &port_arg,
            "--db",
            &db,
            "--append",
            "-o",
            &report_arg,
        ]);
        assert!(output.status.success(), "{}", stderr(&output));
    }
    let text = fs::read_to_string(&report).expect("read report");
    assert_eq!(text.matches("Target IP:").count(), 2, "{text}");
}
