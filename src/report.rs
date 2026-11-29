use crate::model::ScanReport;
use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    Text,
    Json,
    Csv,
    Xml,
    Html,
    Sarif,
}

impl Format {
    pub fn parse(s: &str) -> Format {
        match s.to_ascii_lowercase().as_str() {
            "json" => Format::Json,
            "csv" => Format::Csv,
            "xml" => Format::Xml,
            "html" => Format::Html,
            "sarif" => Format::Sarif,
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
    out
}

pub fn json(report: &ScanReport) -> String {
    let doc = serde_json::json!({
        "rnikto_version": env!("CARGO_PKG_VERSION"),
        "host": report.host,
        "ip": report.ip,
        "port": report.port,
        "server": report.server,
        "requests": report.requests,
        "errors": report.errors,
        "elapsed_seconds": report.elapsed.as_secs_f64(),
        "items": report.items,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

pub fn csv(report: &ScanReport) -> String {
    let mut out = String::from("nikto_id,method,uri,message\n");
    let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    for i in &report.items {
        out.push_str(&format!(
            "{},{},{},{}\n",
            q(&i.id),
            q(&i.method),
            q(&i.uri),
            q(&i.rendered_message())
        ));
    }
    out
}

pub fn xml(report: &ScanReport) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<niktoscan>\n");
    out.push_str(&format!(
        "  <scandetails targetip=\"{}\" targethostname=\"{}\" targetport=\"{}\" server=\"{}\" requests=\"{}\" errors=\"{}\">\n",
        esc(&report.ip),
        esc(&report.host),
        report.port,
        esc(&report.server),
        report.requests,
        report.errors
    ));
    for i in &report.items {
        out.push_str(&format!(
            "    <item id=\"{}\" method=\"{}\" uri=\"{}\">{}</item>\n",
            esc(&i.id),
            esc(&i.method),
            esc(&i.uri),
            esc(&i.rendered_message())
        ));
    }
    out.push_str("  </scandetails>\n</niktoscan>\n");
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

pub fn render(report: &ScanReport, format: Format) -> String {
    match format {
        Format::Text => text(report),
        Format::Json => json(report),
        Format::Csv => csv(report),
        Format::Xml => xml(report),
        Format::Html => html(report),
        Format::Sarif => sarif(report),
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
