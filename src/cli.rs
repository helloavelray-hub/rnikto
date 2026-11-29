use clap::Parser;
use std::path::PathBuf;

/// rnikto - a fast, Nikto-compatible web server scanner.
#[derive(Parser, Debug)]
#[command(
    name = "rnikto",
    disable_help_flag = true,
    disable_version_flag = true,
    about = None
)]
pub struct Args {
    /// Target host or IP
    #[arg(short = 'h', long = "host")]
    pub host: Option<String>,

    /// Target port (default 80, or 443 with --ssl)
    #[arg(short = 'p', long = "port")]
    pub port: Option<u16>,

    /// Force SSL/TLS
    #[arg(long = "ssl")]
    pub ssl: bool,

    /// Write the report to this file
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Report format: text, json, csv, xml, html
    #[arg(short = 'F', long = "Format", default_value = "text")]
    pub format: String,

    /// Nikto tuning string, e.g. "123b" or "x6"
    #[arg(long = "Tuning", alias = "tuning")]
    pub tuning: Option<String>,

    /// Per-request timeout in seconds
    #[arg(long = "timeout", default_value_t = 10)]
    pub timeout: u64,

    /// Override the User-Agent
    #[arg(long = "useragent")]
    pub useragent: Option<String>,

    /// Host header to use instead of the target host
    #[arg(long = "vhost")]
    pub vhost: Option<String>,

    /// CGI directories: "all", "none", or a space separated list
    #[arg(short = 'C', long = "cgidirs")]
    pub cgidirs: Option<String>,

    /// Only run these Nikto test IDs (comma separated)
    #[arg(long = "test-id", alias = "ids", value_delimiter = ',')]
    pub ids: Option<Vec<String>>,

    /// Credentials for the auth plugin, as user:pass (Nikto's -id)
    #[arg(short = 'i', long = "id")]
    pub auth: Option<String>,

    /// Nikto mutation modes: 1=password file, 2=dirs, 3=cgi, 4=apache,
    /// 5=cgi dirs, 6=all, or "all"
    #[arg(short = 'm', long = "mutate")]
    pub mutate: Option<String>,

    /// Extra mutation dictionaries, as file:key=value pairs
    #[arg(long = "mutate-options")]
    pub mutate_options: Option<String>,

    /// IDS evasion modes 1-8 (Nikto -evasion)
    #[arg(short = 'e', long = "evasion")]
    pub evasion: Option<String>,

    /// Enable only (+) or disable (-) plugins, e.g. "springboot,-auth"
    #[arg(long = "Plugins", alias = "plugins", allow_hyphen_values = true)]
    pub plugins: Option<String>,

    /// Show a live request counter on stderr
    #[arg(long = "progress")]
    pub progress: bool,

    /// Stop the scan after this many seconds
    #[arg(long = "maxtime")]
    pub maxtime: Option<u64>,

    /// Minimum delay between request starts, in seconds (fractions allowed)
    #[arg(long = "Pause", alias = "pause", default_value_t = 0.0)]
    pub pause: f64,

    /// Cookie header value, e.g. "session=abc; theme=dark"
    #[arg(long = "cookies")]
    pub cookies: Option<String>,

    /// Extra request header, repeatable: "Name: value"
    #[arg(long = "add-header", alias = "addheader")]
    pub add_header: Vec<String>,

    /// Route requests through an HTTP proxy, e.g. http://127.0.0.1:8080
    #[arg(long = "useproxy")]
    pub proxy: Option<String>,

    /// Accepted for Nikto CLI compatibility (rnikto never prompts)
    #[arg(long = "ask")]
    pub ask: Option<String>,

    /// Scan a single URI only (Nikto -Single)
    #[arg(long = "Single", alias = "single")]
    pub single: Option<String>,

    /// Append to the output file instead of truncating it
    #[arg(long = "append")]
    pub append: bool,

    /// List plugin names and exit
    #[arg(long = "list-plugins")]
    pub list_plugins: bool,

    /// List test IDs from the database and exit
    #[arg(long = "list-tests")]
    pub list_tests: bool,

    /// Print shell completions and exit (bash, zsh, fish, powershell, elvish)
    #[arg(long = "completions", value_name = "SHELL")]
    pub completions: Option<String>,

    /// Exit with status 2 when at least one finding is reported
    #[arg(long = "fail-on-findings")]
    pub fail_on_findings: bool,

    /// Display flags (Nikto -Display): V verbose, 1 redirects, 2 cookies,
    /// 3 HTTP 200, 4 URLs
    #[arg(long = "Display", alias = "display")]
    pub display: Option<String>,

    /// Validate the Nikto databases and exit
    #[arg(long = "dbcheck")]
    pub dbcheck: bool,

    /// Requests per second ceiling (overrides --Pause when both are set)
    #[arg(long = "rate")]
    pub rate: Option<f64>,

    /// Prepend this path to every request (Nikto -root)
    #[arg(long = "root")]
    pub root: Option<String>,

    /// Retry transport errors N times
    #[arg(long = "retries", default_value_t = 0)]
    pub retries: u32,

    /// Keep a cookie jar across requests
    #[arg(long = "cookie-jar")]
    pub cookie_jar: bool,

    /// Directory containing the Nikto databases
    #[arg(long = "db")]
    pub db: Option<PathBuf>,

    /// Parallel in-flight requests
    #[arg(long = "concurrency", default_value_t = 25)]
    pub concurrency: usize,

    /// Accepted for Nikto CLI compatibility (rnikto never prompts)
    #[arg(long = "nointeractive")]
    pub nointeractive: bool,

    /// Follow HTTP redirects (default: off, like Nikto)
    #[arg(long = "followredirects", alias = "follow-redirects")]
    pub followredirects: bool,

    /// Print version
    #[arg(long = "version")]
    pub version: bool,

    /// Print this help
    #[arg(short = 'H', long = "help")]
    pub help: bool,
}

pub fn parse() -> Args {
    Args::parse_from(normalize_args(std::env::args_os()))
}

/// Nikto's CLI uses single-dash long options (`-Tuning`, `-id`, `-mutate`).
/// Rewrite those to GNU style before clap sees them so both spellings work.
fn normalize_args<I, S>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    args.into_iter()
        .map(Into::into)
        .map(|arg: std::ffi::OsString| {
            let s = arg.to_string_lossy();
            if !s.starts_with('-') || s.starts_with("--") || s.len() <= 2 {
                return arg;
            }
            match s.chars().nth(1) {
                Some(c) if c.is_ascii_alphabetic() => {
                    std::ffi::OsString::from(format!("--{}", &s[1..]))
                }
                _ => arg,
            }
        })
        .collect()
}

pub fn help_text() -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "rnikto {} - fast Nikto-compatible web server scanner\n\n",
        env!("CARGO_PKG_VERSION")
    ));
    s.push_str("Usage: rnikto -h <host> [options]\n\n");
    s.push_str("  -h, --host <host>        target host or IP\n");
    s.push_str("  -p, --port <port>        target port (default 80 / 443 with --ssl)\n");
    s.push_str("      --ssl                force TLS\n");
    s.push_str("  -o, --output <file>      write report to file\n");
    s.push_str("  -F, --Format <fmt>       text | json | csv | xml | html | sarif | sql\n");
    s.push_str("      --Tuning <str>       Nikto tuning string (default: all tests)\n");
    s.push_str("      --test-id <a,b,c>    run only these Nikto test IDs\n");
    s.push_str("  -i, --id <user:pass>     credentials for the auth plugin\n");
    s.push_str("  -m, --mutate <modes>     mutation modes 1-6, or \"all\"\n");
    s.push_str("      --mutate-options <s> extra mutation dictionaries\n");
    s.push_str("  -e, --evasion <modes>    IDS evasion modes (1,2,3,4,5,7,8)\n");
    s.push_str("      --Plugins <list>     enable/disable plugins, e.g. \"springboot,-auth\"\n");
    s.push_str("      --progress           live request counter on stderr\n");
    s.push_str("      --maxtime <secs>     stop the scan after this long\n");
    s.push_str("      --Pause <secs>       minimum gap between request starts\n");
    s.push_str("      --cookies <str>      Cookie header value\n");
    s.push_str("      --add-header <h>     extra request header, repeatable\n");
    s.push_str("      --useproxy <url>     send requests through a proxy\n");
    s.push_str("      --rate <n>           requests/second ceiling\n");
    s.push_str("      --root <path>        prefix every request path\n");
    s.push_str("      --retries <n>        retry transport errors (default 0)\n");
    s.push_str("      --cookie-jar         persist cookies across requests\n");
    s.push_str("      --Display <flags>    V verbose, 1 redirects, 2 cookies, 3 200s, 4 URLs\n");
    s.push_str("      --fail-on-findings   exit 2 when findings are reported\n");
    s.push_str("      --Single <uri>       scan only this URI\n");
    s.push_str("      --append             append to the output file\n");
    s.push_str("      --list-plugins       list plugin names and exit\n");
    s.push_str("      --list-tests         list test IDs from the database and exit\n");
    s.push_str("      --completions <sh>   print shell completions and exit\n");
    s.push_str("      --dbcheck            validate the databases and exit\n");
    s.push_str("      --timeout <secs>     per-request timeout (default 10)\n");
    s.push_str("      --concurrency <n>    parallel requests (default 25)\n");
    s.push_str("      --useragent <ua>     override User-Agent\n");
    s.push_str("      --vhost <host>       Host header override\n");
    s.push_str("  -C, --cgidirs <val>      CGI dirs: all | none | \"/cgi-bin/ ...\"\n");
    s.push_str("      --db <dir>           Nikto databases directory\n");
    s.push_str("      --followredirects    follow redirects\n");
    s.push_str("      --version            print version\n");
    s.push_str("  -H, --help               this help\n");
    s
}

#[cfg(test)]
mod tests {
    use super::normalize_args;
    use std::ffi::OsString;

    fn norm(args: &[&str]) -> Vec<String> {
        normalize_args(args.iter().map(OsString::from))
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn nikto_single_dash_long_options_are_rewritten() {
        assert_eq!(
            norm(&["rnikto", "-Tuning", "23", "-id", "a:b"]),
            vec!["rnikto", "--Tuning", "23", "--id", "a:b"]
        );
    }

    #[test]
    fn short_options_and_gnu_options_are_untouched() {
        assert_eq!(
            norm(&["rnikto", "-h", "example.com", "--db", "/x", "-"]),
            vec!["rnikto", "-h", "example.com", "--db", "/x", "-"]
        );
    }
}
