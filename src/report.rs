use crate::model::{Item, ScanReport};
use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

/// Nikto release whose databases, IDs and report layouts rnikto tracks.
const NIKTO_VERSION: &str = "2.6.1";

/// Header emitted by Nikto's CSV reporter (`nikto_report_csv.plugin`).
///
/// The bundled 2.6.1 plugin writes a `"Nikto - v2.6.1/..."` banner instead of a
/// column header and omits the id column; the classic eight-column layout is
/// kept here because it is the documented/consumed schema. `osvdb` has no
/// equivalent in the rnikto model and stays empty.
const CSV_HEADER: &str =
    "\"host\",\"ip\",\"port\",\"osvdb\",\"id\",\"method\",\"uri\",\"message\"\n";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Text,
    Json,
    Csv,
    Xml,
    Html,
    Sarif,
    Sql,
}

impl Format {
    pub fn parse(s: &str) -> Format {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Format::Json,
            "csv" => Format::Csv,
            "xml" => Format::Xml,
            "html" => Format::Html,
            "sarif" => Format::Sarif,
            // report_sqlg registers itself as "sql"; "sqlg" is accepted so
            // scripts that name the plugin directly keep working.
            "sql" | "sqlg" => Format::Sql,
            _ => Format::Text,
        }
    }
}

pub fn text(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("---------------------------------------------------------------------------\n");
    out.push_str(&format!(
        "- rnikto {} (Nikto-compatible engine, Nikto v2.6.1 databases)\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("---------------------------------------------------------------------------\n");
    out.push_str(&format!("+ Target IP:          {}\n", report.ip));
    out.push_str(&format!("+ Target Hostname:    {}\n", report.host));
    out.push_str(&format!("+ Target Port:        {}\n", report.port));
    if !report.server.is_empty() {
        out.push_str(&format!("+ Server: {}\n", report.server));
    }
    out.push_str("---------------------------------------------------------------------------\n");
    for item in &report.items {
        out.push_str(&item.console_line());
        out.push('\n');
    }
    out.push_str("---------------------------------------------------------------------------\n");
    out.push_str(&format!(
        "+ {} requests: {} errors and {} items reported on the remote host\n",
        report.requests,
        report.errors,
        report.items.len()
    ));
    out.push_str(&format!(
        "+ Scan time: {:.2}s ({:.0} requests/sec)\n",
        report.elapsed.as_secs_f64(),
        report.requests as f64 / report.elapsed.as_secs_f64().max(0.000001)
    ));
    if report.truncated {
        out.push_str("+ NOTE: scan stopped early (--maxtime); results are partial\n");
    }
    out
}

pub fn json(report: &ScanReport) -> String {
    let doc = serde_json::json!({
        "schema_version": "1",
        "rnikto_version": env!("CARGO_PKG_VERSION"),
        "host": report.host,
        "ip": report.ip,
        "port": report.port,
        "server": report.server,
        "requests": report.requests,
        "errors": report.errors,
        "elapsed_seconds": report.elapsed.as_secs_f64(),
        "truncated": report.truncated,
        "items": report.items,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// CSV output modelled on `nikto_report_csv.plugin`.
///
/// Nikto splits an item's URI on whitespace and strips a leading
/// "<uri>: " from the message before writing the row. Only the message cell
/// gets the plugin's backslash-quote treatment; the other cells are passed
/// through `csv_safecell` (prefix a cell starting with = + @ - with a single
/// quote) like the Perl reporter.
pub fn csv(report: &ScanReport) -> String {
    let mut out = String::from(CSV_HEADER);
    for item in &report.items {
        let message = normalized_message(item);
        for uri in item.uri.split_whitespace() {
            let message = strip_leading_uri(&message, uri);
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{}\n",
                csv_quoted(&report.host),
                csv_quoted(&report.ip),
                csv_quoted(&report.port.to_string()),
                csv_quoted(""),
                csv_quoted(&item.id),
                csv_quoted(&item.method),
                csv_quoted(uri),
                csv_message_cell(&message),
            ));
        }
    }
    out
}

pub fn xml(report: &ScanReport) -> String {
    let (start, end) = report_span(report);
    xml_with(report, start, end, &cli_options())
}

/// `nikto_report_xml.plugin` structure: `<niktoscans>` root, one
/// `<niktoscan>` per host, `<scandetails>` attributes and `<item>` entries.
/// Times are Unix seconds so the renderer can be tested with a fixed clock.
fn xml_with(report: &ScanReport, start: i64, end: i64, options: &str) -> String {
    let tls = target_tls(report);
    let scheme = if tls { "https" } else { "http" };
    let hostname = if report.host.is_empty() {
        report.ip.as_str()
    } else {
        report.host.as_str()
    };
    let siteip = format!("{scheme}://{}:{}/", report.ip, report.port);
    let sitename = if report.host.is_empty() {
        "N/A".to_string()
    } else {
        format!("{scheme}://{}:{}/", report.host, report.port)
    };
    let elapsed = report.elapsed.as_secs();

    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<niktoscans>\n");
    out.push_str(&format!(
        "  <niktoscan hoststest=\"0\" options=\"{}\" version=\"{}\" scanstart=\"{}\" scanend=\"{}\" scanelapsed=\"{}\" nxmlversion=\"1.2\">\n",
        xml_escape(options),
        env!("CARGO_PKG_VERSION"),
        xml_escape(&ctime(&local_time(start))),
        xml_escape(&ctime(&local_time(end))),
        elapsed
    ));
    out.push_str(&format!(
        "    <scandetails targetip=\"{}\" targethostname=\"{}\" targetport=\"{}\" targetbanner=\"{}\" starttime=\"{}\" sitename=\"{}\" siteip=\"{}\" hostheader=\"{}\" errors=\"{}\" checks=\"{}\">\n",
        xml_escape(&report.ip),
        xml_escape(&report.host),
        report.port,
        xml_escape(&report.server),
        xml_escape(&date_disp(&local_time(start))),
        xml_escape(&sitename),
        xml_escape(&siteip),
        xml_escape(hostname),
        report.errors,
        report.requests
    ));
    for item in &report.items {
        out.push_str(&format!(
            "      <item id=\"{}\" method=\"{}\" uri=\"{}\">{}</item>\n",
            xml_escape(&item.id),
            xml_escape(&item.method),
            xml_escape(&item.uri),
            xml_escape(&normalized_message(item))
        ));
    }
    out.push_str(&format!(
        "      <statistics elapsed=\"{}\" itemsfound=\"{}\" itemstested=\"{}\" endtime=\"{}\"/>\n",
        elapsed,
        report.items.len(),
        report.requests,
        xml_escape(&date_disp(&local_time(end)))
    ));
    out.push_str("    </scandetails>\n  </niktoscan>\n</niktoscans>\n");
    out
}

pub fn html(report: &ScanReport) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut out = String::from(
        "<!doctype html><meta charset=\"utf-8\"><title>rnikto scan</title>\n\
         <style>body{font:14px/1.5 system-ui;margin:2rem;max-width:70rem}td{padding:.3rem .6rem;border-bottom:1px solid #ddd}code{color:#b3005e}</style>\n",
    );
    out.push_str(&format!(
        "<h1>rnikto scan of {}:{}</h1><p>Server: {} &middot; {} requests &middot; {} errors &middot; {:.2}s</p>",
        esc(&report.host),
        report.port,
        esc(&report.server),
        report.requests,
        report.errors,
        report.elapsed.as_secs_f64()
    ));
    out.push_str("<table><tr><th>id</th><th>method</th><th>uri</th><th>finding</th></tr>");
    for i in &report.items {
        out.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&i.id),
            esc(&i.method),
            esc(&i.uri),
            esc(&i.rendered_message())
        ));
    }
    out.push_str("</table>");
    out
}

/// SQL inserts modelled on `nikto_report_sqlg.plugin` (`sqlg_open`,
/// `sqlg_host_start`, `sqlg_item`).
///
/// The request/response BLOB columns of the plugin are omitted: rnikto keeps
/// no raw wire data on an `Item`, so every row uses the ten-column statement
/// from `sqlg_host_start`.
pub fn sql(report: &ScanReport) -> String {
    let (start, end) = report_span(report);
    sql_with(report, &cli_options(), start, end)
}

fn sql_with(report: &ScanReport, options: &str, start: i64, end: i64) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# rnikto - v{}/{}\n",
        env!("CARGO_PKG_VERSION"),
        NIKTO_VERSION
    ));
    out.push_str(&format!("# Options:       {}\n", sql_quote(options)));
    out.push_str(&format!("# Start Time:    {}\n", ctime(&local_time(start))));
    out.push_str(&format!("# End Time:      {}\n\n", ctime(&local_time(end))));

    let scan_id = scan_id(report, start);
    let tls = u8::from(target_tls(report));
    let hostname = if report.host.is_empty() {
        report.ip.as_str()
    } else {
        report.host.as_str()
    };
    let port = report.port.to_string();

    // sqlg_host_start(): one synthetic row carrying the server banner.
    let banner = if report.server.is_empty() {
        "Host scan started".to_string()
    } else {
        format!("Server banner: {}", report.server)
    };
    out.push_str(
        &SqlRow {
            scan_id: &scan_id,
            test_id: "999958",
            ip: &report.ip,
            hostname,
            port: &port,
            tls,
            refs: "0",
            method: "GET",
            uri: "/",
            message: &banner,
        }
        .statement(),
    );

    for item in &report.items {
        let message = normalized_message(item);
        for uri in item.uri.split_whitespace() {
            let message = strip_leading_uri(&message, uri);
            out.push_str(
                &SqlRow {
                    scan_id: &scan_id,
                    test_id: &item.id,
                    ip: &report.ip,
                    hostname,
                    port: &port,
                    tls,
                    refs: &item.references,
                    method: &item.method,
                    uri,
                    message: &message,
                }
                .statement(),
            );
        }
    }
    out
}

pub fn render(report: &ScanReport, format: Format) -> String {
    match format {
        Format::Text => text(report),
        Format::Json => json(report),
        Format::Csv => csv(report),
        Format::Xml => xml(report),
        Format::Html => html(report),
        Format::Sarif => sarif(report),
        Format::Sql => sql(report),
    }
}

/// SARIF 2.1.0 so CI systems (GitHub code scanning, Azure DevOps) can ingest
/// results without a custom parser.
pub fn sarif(report: &ScanReport) -> String {
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for item in &report.items {
        if seen.insert(item.id.as_str()) {
            rules.push(serde_json::json!({
                "id": item.id,
                "name": format!("nikto-{}", item.id),
                "shortDescription": { "text": item.rendered_message() },
                "helpUri": "https://github.com/sullo/nikto/wiki",
            }));
        }
    }
    let results: Vec<serde_json::Value> = report
        .items
        .iter()
        .map(|item| {
            serde_json::json!({
                "ruleId": item.id,
                "level": "warning",
                "message": { "text": item.rendered_message() },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": item.uri }
                    }
                }],
                "properties": { "method": item.method, "uri": item.uri },
            })
        })
        .collect();
    let doc = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rnikto",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/helloavelray-hub/rnikto",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

pub fn write_to(path: &Path, content: &str, append: bool) -> Result<()> {
    let mut f = if append {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    } else {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
    }
    .with_context(|| format!("cannot open {}", path.display()))?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared formatting helpers
// ---------------------------------------------------------------------------

/// Nikto's add_vulnerability() guarantees a trailing period before the item
/// reaches a reporter. `Item::message` keeps the raw text, so do it here.
fn normalized_message(item: &Item) -> String {
    let mut message = item.message.clone();
    if !message.ends_with('.') {
        message.push('.');
    }
    message
}

/// `$msg =~ s/^$uri:\s//` from the CSV and SQL reporters. Perl removes exactly
/// one whitespace character after the colon.
fn strip_leading_uri(message: &str, uri: &str) -> String {
    let prefix = format!("{uri}:");
    if let Some(rest) = message.strip_prefix(&prefix) {
        let mut chars = rest.chars();
        if matches!(chars.next(), Some(c) if c.is_whitespace()) {
            return chars.as_str().to_string();
        }
    }
    message.to_string()
}

/// `csv_safecell()`: stop spreadsheet formula injection.
fn csv_safecell(cell: &str) -> String {
    if cell.starts_with(['=', '+', '@', '-']) {
        format!("'{cell}")
    } else {
        cell.to_string()
    }
}

fn csv_quoted(cell: &str) -> String {
    format!("\"{}\"", csv_safecell(cell))
}

/// The Perl CSV reporter first rewrites `"` to `\"` in the message cell, then
/// applies csv_safecell(). Reproduce that (non-RFC) quoting for parity.
fn csv_message_cell(message: &str) -> String {
    let escaped = message.replace('"', "\\\"");
    format!("\"{}\"", csv_safecell(&escaped))
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// `sql_quote()`: drop NULs, double backslashes, double single quotes.
fn sql_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\0' => {}
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            _ => out.push(c),
        }
    }
    out
}

struct SqlRow<'a> {
    scan_id: &'a str,
    test_id: &'a str,
    ip: &'a str,
    hostname: &'a str,
    port: &'a str,
    tls: u8,
    refs: &'a str,
    method: &'a str,
    uri: &'a str,
    message: &'a str,
}

impl SqlRow<'_> {
    fn statement(&self) -> String {
        format!(
            "insert into nikto_table (scanid, testid, ip, hostname, port, tls, refs, httpmethod, uri, message) values('{}','{}','{}','{}','{}','{}','{}','{}','{}','{}');\n",
            sql_quote(self.scan_id),
            sql_quote(self.test_id),
            sql_quote(self.ip),
            sql_quote(self.hostname),
            sql_quote(self.port),
            self.tls,
            sql_quote(self.refs),
            sql_quote(self.method),
            sql_quote(self.uri),
            sql_quote(self.message),
        )
    }
}

/// `generate_scanid()` from nikto_core: md5 of protocol://host:port/GMT-stamp.
fn scan_id(report: &ScanReport, started: i64) -> String {
    let scheme = if target_tls(report) { "https" } else { "http" };
    let hostname = if report.host.is_empty() {
        report.ip.as_str()
    } else {
        report.host.as_str()
    };
    let stamp = gmt_stamp(started);
    md5_hex(&format!("{scheme}://{hostname}:{}/{stamp}", report.port))
}

fn md5_hex(data: &str) -> String {
    use md5::{Digest, Md5};
    format!("{:x}", Md5::digest(data.as_bytes()))
}

/// `ScanReport` carries no TLS flag (reporters may not modify the model), so
/// infer it: the ssl plugin only emits 000137 after a completed handshake, and
/// 443/8443 are the conventional TLS ports.
fn target_tls(report: &ScanReport) -> bool {
    report.items.iter().any(|item| item.id == "000137") || matches!(report.port, 443 | 8443)
}

/// Redact the password part of `-i user:pass` / `-id user:pass` / `--id`.
fn redact_options(args: Vec<String>) -> Vec<String> {
    let mut args = args;
    let mut i = 0;
    while i + 1 < args.len() {
        let flag = args[i].to_ascii_lowercase();
        if flag == "-i" || flag == "-id" || flag == "--id" {
            if let Some((user, _)) = args[i + 1].split_once(':') {
                args[i + 1] = format!("{user}:****");
            }
        }
        i += 1;
    }
    args
}

fn cli_options() -> String {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    redact_options(args).join(" ")
}

// ---------------------------------------------------------------------------
// Date handling
// ---------------------------------------------------------------------------

/// Broken-down time with `struct tm` semantics (local time).
#[derive(Clone, Copy, Debug)]
struct CivilTime {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    /// 0 = Sunday.
    weekday: u32,
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Scan start/end derived from the measured elapsed time, matching the way
/// Nikto records `start_time` and `end_time` around a host scan.
fn report_span(report: &ScanReport) -> (i64, i64) {
    let end = unix_now();
    let start = end.saturating_sub(report.elapsed.as_secs() as i64);
    (start, end)
}

#[cfg(unix)]
fn local_time(secs: i64) -> CivilTime {
    let stamp = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: localtime_r writes only into `tm` and is thread-safe. A null
    // return means the timestamp is out of range; fall back to UTC.
    let ok = unsafe { libc::localtime_r(&stamp, &mut tm) };
    if ok.is_null() {
        return utc_time(secs);
    }
    CivilTime {
        year: tm.tm_year + 1900,
        month: (tm.tm_mon + 1) as u32,
        day: tm.tm_mday as u32,
        hour: tm.tm_hour as u32,
        minute: tm.tm_min as u32,
        second: tm.tm_sec as u32,
        weekday: tm.tm_wday as u32,
    }
}

#[cfg(not(unix))]
fn local_time(secs: i64) -> CivilTime {
    utc_time(secs)
}

fn utc_time(secs: i64) -> CivilTime {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    CivilTime {
        year,
        month,
        day,
        hour: (secs_of_day / 3_600) as u32,
        minute: ((secs_of_day % 3_600) / 60) as u32,
        second: (secs_of_day % 60) as u32,
        // 1970-01-01 was a Thursday (tm_wday 4).
        weekday: (days + 4).rem_euclid(7) as u32,
    }
}

/// Howard Hinnant's days-to-civil conversion.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year } as i32,
        month as u32,
        day as u32,
    )
}

/// Perl's `localtime($t)` in string context: "Thu Nov 29 06:05:00 2026".
fn ctime(t: &CivilTime) -> String {
    format!(
        "{} {} {:>2} {:02}:{:02}:{:02} {}",
        WEEKDAYS[(t.weekday as usize) % 7],
        MONTHS[((t.month.clamp(1, 12)) - 1) as usize],
        t.day,
        t.hour,
        t.minute,
        t.second,
        t.year
    )
}

/// Nikto's date_disp(): "2026-11-29 06:05:00".
fn date_disp(t: &CivilTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// The GMT stamp generate_scanid() hashes: "2026:11:29:06:05:00GMT".
fn gmt_stamp(secs: i64) -> String {
    let t = utc_time(secs);
    format!(
        "{:04}:{:02}:{:02}:{:02}:{:02}:{:02}GMT",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn fixture() -> ScanReport {
        ScanReport {
            host: "example.com".to_string(),
            ip: "192.0.2.10".to_string(),
            port: 80,
            server: "Apache/2.4".to_string(),
            items: vec![Item::new(
                "000001",
                "GET",
                "/admin/",
                "/admin/: Admin page found".to_string(),
                "CVE-2020-1234",
            )],
            requests: 42,
            errors: 1,
            elapsed: Duration::from_secs(7),
            truncated: false,
        }
    }

    #[test]
    fn format_parsing_covers_nikto_names() {
        assert_eq!(Format::parse("sql"), Format::Sql);
        assert_eq!(Format::parse("SQLG"), Format::Sql);
        assert_eq!(Format::parse(" sql "), Format::Sql);
        assert_eq!(Format::parse("json"), Format::Json);
        assert_eq!(Format::parse("csv"), Format::Csv);
        assert_eq!(Format::parse("xml"), Format::Xml);
        assert_eq!(Format::parse("html"), Format::Html);
        assert_eq!(Format::parse("sarif"), Format::Sarif);
        assert_eq!(Format::parse("nbe"), Format::Text);
    }

    #[test]
    fn json_has_schema_version_and_keeps_keys() {
        let doc: serde_json::Value = serde_json::from_str(&json(&fixture())).unwrap();
        assert_eq!(doc["schema_version"].as_str(), Some("1"));
        assert_eq!(doc["host"].as_str(), Some("example.com"));
        assert_eq!(
            doc["rnikto_version"].as_str(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert!(doc["items"].is_array());
        assert_eq!(doc["items"][0]["id"].as_str(), Some("000001"));
    }

    #[test]
    fn sql_quote_strips_nul_and_doubles_quotes() {
        assert_eq!(sql_quote("plain"), "plain");
        assert_eq!(sql_quote("it's"), "it''s");
        assert_eq!(sql_quote(r"C:\path\"), r"C:\\path\\");
        assert_eq!(sql_quote("a\0b"), "ab");
        assert_eq!(sql_quote("'\0\\"), "''\\\\");
    }

    #[test]
    fn sql_output_has_plugin_header_and_statement_shape() {
        let out = sql_with(&fixture(), "-h example.com", 1_700_000_000, 1_700_000_042);
        assert!(out.starts_with(&format!(
            "# rnikto - v{}/{}\n# Options:       -h example.com\n# Start Time:    ",
            env!("CARGO_PKG_VERSION"),
            NIKTO_VERSION
        )));
        assert!(out.contains("\n\ninsert into nikto_table (scanid, testid, ip, hostname, port, tls, refs, httpmethod, uri, message) values("));
        assert!(out.contains(
            "'999958','192.0.2.10','example.com','80','0','0','GET','/','Server banner: Apache/2.4');"
        ));
        assert!(out.contains(
            "'000001','192.0.2.10','example.com','80','0','CVE-2020-1234','GET','/admin/','Admin page found.');"
        ));
        // One banner row plus one row for the single item.
        assert_eq!(out.matches("insert into nikto_table").count(), 2);
        // scanid is the 32-character md5 generate_scanid() would produce.
        let first = out
            .lines()
            .find(|line| line.starts_with("insert into"))
            .unwrap();
        assert!(first.contains("values('"));
        let scan_id = first.split("values('").nth(1).unwrap();
        let scan_id = scan_id.split('\'').next().unwrap();
        assert_eq!(scan_id.len(), 32);
        assert!(scan_id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sql_uses_tls_flag_on_https_ports() {
        let mut report = fixture();
        report.port = 443;
        let out = sql_with(&report, "", 1_700_000_000, 1_700_000_042);
        assert!(out.contains("'192.0.2.10','example.com','443','1',"));
    }

    #[test]
    fn csv_header_and_nikto_quoting() {
        let mut report = fixture();
        report.items[0].message = "=cmd \"quoted\"".to_string();
        let out = csv(&report);
        assert_eq!(out.lines().next().unwrap(), CSV_HEADER.trim_end());
        assert!(out.contains("\"host\",\"ip\",\"port\",\"osvdb\",\"id\""));
        // csv_safecell() prefixes formula-looking cells and the message cell
        // uses the plugin's backslash-escaped quotes.
        assert!(out.contains(
            "\"example.com\",\"192.0.2.10\",\"80\",\"\",\"000001\",\"GET\",\"/admin/\",\"'=cmd \\\"quoted\\\".\""
        ));
    }

    #[test]
    fn csv_strips_the_leading_uri_from_the_message() {
        let out = csv(&fixture());
        assert!(out.contains("\"Admin page found.\""));
        assert!(!out.contains("/admin/: Admin"));
    }

    #[test]
    fn xml_escapes_attributes_and_text() {
        let mut report = fixture();
        report.host = "ex&ample<host>".to_string();
        report.server = "<banner> & \"more\"".to_string();
        report.items[0].uri = "/x?a=1&b=2".to_string();
        report.items[0].message = "a < b & \"c\"".to_string();

        let out = xml_with(&report, 1_700_000_000, 1_700_000_042, "-h ex&ample");
        assert!(out.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<niktoscans>\n"));
        assert!(out.contains("options=\"-h ex&amp;ample\""));
        assert!(out.contains("targethostname=\"ex&amp;ample&lt;host&gt;\""));
        assert!(out.contains("targetbanner=\"&lt;banner&gt; &amp; &quot;more&quot;\""));
        assert!(out.contains("hostheader=\"ex&amp;ample&lt;host&gt;\""));
        assert!(out.contains("sitename=\"http://ex&amp;ample&lt;host&gt;:80/\""));
        assert!(out.contains("siteip=\"http://192.0.2.10:80/\""));
        assert!(out.contains("errors=\"1\""));
        assert!(out.contains("checks=\"42\""));
        assert!(out.contains(
            "<item id=\"000001\" method=\"GET\" uri=\"/x?a=1&amp;b=2\">a &lt; b &amp; &quot;c&quot;.</item>"
        ));
        assert!(
            out.contains("<statistics elapsed=\"7\" itemsfound=\"1\" itemstested=\"42\" endtime=")
        );
        assert!(out.trim_end().ends_with("</niktoscans>"));
    }

    #[test]
    fn xml_injected_clock_controls_timestamps() {
        let out = xml_with(&fixture(), 1_700_000_000, 1_700_000_042, "");
        assert!(out.contains("scanelapsed=\"7\""));
        assert!(out.contains(&format!(
            "scanstart=\"{}\"",
            ctime(&local_time(1_700_000_000))
        )));
        assert!(out.contains(&format!(
            "starttime=\"{}\"",
            date_disp(&local_time(1_700_000_000))
        )));
        assert!(out.contains(&format!(
            "endtime=\"{}\"",
            date_disp(&local_time(1_700_000_042))
        )));
        // date_disp always emits the fixed-width Nikto timestamp.
        let re = regex::Regex::new(r#"starttime="\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}""#).unwrap();
        assert!(re.is_match(&out), "{out}");
    }

    #[test]
    fn ctime_and_date_disp_match_perl_formatting() {
        let t = utc_time(0);
        assert_eq!(ctime(&t), "Thu Jan  1 00:00:00 1970");
        assert_eq!(date_disp(&t), "1970-01-01 00:00:00");
        assert_eq!(gmt_stamp(0), "1970:01:01:00:00:00GMT");

        let nov9 = CivilTime {
            year: 2026,
            month: 11,
            day: 9,
            hour: 6,
            minute: 5,
            second: 0,
            weekday: 1,
        };
        assert_eq!(ctime(&nov9), "Mon Nov  9 06:05:00 2026");
        assert_eq!(date_disp(&nov9), "2026-11-09 06:05:00");
    }

    #[test]
    fn cli_options_redact_credentials() {
        let redacted = redact_options(vec![
            "-h".to_string(),
            "example.com".to_string(),
            "-i".to_string(),
            "admin:hunter2".to_string(),
            "--id".to_string(),
            "bob:secret".to_string(),
        ]);
        assert_eq!(
            redacted,
            vec!["-h", "example.com", "-i", "admin:****", "--id", "bob:****"]
        );
    }
}
