mod auth;
mod checks;
mod cli;
mod db;
mod dsl;
mod expand;
mod extra;
mod http;
mod model;
mod mutations;
mod plugin;
mod plugins;
mod report;
mod scan;
mod ssl;

use anyhow::{bail, Result};
use std::time::Duration;

#[tokio::main]
async fn main() {
    // Behave like a normal Unix filter when stdout is a closed pipe (`| head`).
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Err(err) = run().await {
        eprintln!("+ ERROR: {err:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let args = cli::parse();
    if args.version {
        println!("rnikto {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Some(shell) = &args.completions {
        print_completions(shell)?;
        return Ok(());
    }
    if args.list_plugins {
        print_plugins();
        return Ok(());
    }
    if args.help || (args.host.is_none() && !args.list_tests && !args.dbcheck) {
        print!("{}", cli::help_text());
        return Ok(());
    }

    let db_dir = db::Databases::find_dir(args.db.as_deref())?;
    let databases = db::Databases::load(&db_dir)?;

    if args.list_tests {
        for test in &databases.tests {
            println!("{}\t{}\t{}", test.id, test.tuning, test.uri);
        }
        return Ok(());
    }

    if args.dbcheck {
        let duplicates = {
            let mut seen = std::collections::HashSet::new();
            databases
                .tests
                .iter()
                .filter(|t| !seen.insert(&t.id))
                .count()
        };
        println!("+ databases: {}", db_dir.display());
        println!("+ tests:     {}", databases.tests.len());
        println!("+ variables: {}", databases.variables.len());
        println!("+ outdated:  {}", databases.outdated.len());
        println!("+ banners:   {}", databases.server_msgs.len());
        println!("+ duplicate test IDs: {duplicates}");
        if databases.tests.is_empty() {
            bail!("database check failed: no tests loaded");
        }
        if duplicates > 0 {
            eprintln!("+ warning: duplicate test IDs found");
        }
        return Ok(());
    }

    let host = args.host.clone().unwrap_or_default();
    if host.is_empty() {
        bail!("no target host given (-h)");
    }

    let target = scan::Target::resolve(&host, args.port, args.ssl)?;
    let opts = scan::Options {
        concurrency: args.concurrency,
        timeout: Duration::from_secs(args.timeout.max(1)),
        tuning: args.tuning.clone(),
        ids: args.ids.clone(),
        useragent: args.useragent.clone(),
        vhost: args.vhost.clone(),
        cgidirs: args.cgidirs.clone(),
        follow_redirects: args.followredirects,
        auth: args.auth.clone(),
        mutate: args.mutate.clone(),
        mutate_options: args.mutate_options.clone(),
        evasion: args.evasion.clone(),
        plugins: args.plugins.clone(),
        progress: args.progress,
        maxtime: args.maxtime.map(Duration::from_secs),
        pause: Duration::from_secs_f64(args.pause.max(0.0)),
        cookies: args.cookies.clone(),
        add_headers: args.add_header.clone(),
        proxy: args.proxy.clone(),
        single: args.single.clone(),
        display: args.display.clone(),
        rate: args.rate,
        root: args.root.clone(),
        retries: args.retries,
        cookie_jar: args.cookie_jar,
    };

    let report = scan::run(&databases, &db_dir, &target, &opts).await?;

    if args.fail_on_findings && !report.items.is_empty() {
        eprintln!("+ {} findings (--fail-on-findings)", report.items.len());
        std::process::exit(2);
    }

    let format = report::Format::parse(&args.format);
    let rendered = report::render(&report, format);
    match &args.output {
        Some(path) => {
            report::write_to(path, &rendered, args.append)?;
            println!(
                "+ {} items written to {} ({} requests in {:.2}s)",
                report.items.len(),
                path.display(),
                report.requests,
                report.elapsed.as_secs_f64()
            );
        }
        None => {
            if format == report::Format::Text {
                print!("{rendered}");
            } else {
                println!("{rendered}");
            }
        }
    }
    Ok(())
}

fn print_completions(shell: &str) -> Result<()> {
    use clap::CommandFactory;
    use clap_complete::Shell;
    let shell = match shell.to_ascii_lowercase().as_str() {
        "bash" => Shell::Bash,
        "zsh" => Shell::Zsh,
        "fish" => Shell::Fish,
        "powershell" | "pwsh" => Shell::PowerShell,
        "elvish" => Shell::Elvish,
        other => bail!("unsupported shell \"{other}\"; use bash, zsh, fish, powershell or elvish"),
    };
    let mut cmd = cli::Args::command();
    clap_complete::generate(shell, &mut cmd, "rnikto", &mut std::io::stdout());
    Ok(())
}

/// Plugin inventory used by `--list-plugins` and the docs.
const PLUGINS: &[(&str, &str)] = &[
    ("tests", "db_tests: 7,224 checks"),
    ("ssl", "000137, 999950-999952, 999956, 999957, 999992, 999993"),
    ("auth", "700500 + db_realms defaults"),
    ("headers", "000287, 000427, 000433, 000477, 013587, 011799, 999100, 999104, 999945, 999966, 999971, 999979, 999983-999989"),
    ("cookies", "000029, 999961, 999991"),
    ("options", "000434, 999967, 999972, 999973, 999977, 999985, 999990"),
    ("robots", "999996, 999997"),
    ("favicon", "500xxx"),
    ("multiple_index", "740000"),
    ("shellshock", "999946-999949"),
    ("put_del_test", "999994, 999995"),
    ("content_search", "7505xx"),
    ("outdated", "600xxx"),
    ("msgs", "800xxx, 000435, 801010, 980100"),
    ("springboot", "750001-750004"),
    ("sitefiles", "740001"),
    ("optionsbleed", "740002"),
    ("ms10_070", "999959"),
    ("siebel", "999900-999903"),
    ("negotiate", "999965"),
    ("apacheusers", "000478, 000479, 999999"),
    ("mutations", "299998 (-mutate)"),
];

fn print_plugins() {
    for (name, ids) in PLUGINS {
        println!("{name:<16} {ids}");
    }
}
