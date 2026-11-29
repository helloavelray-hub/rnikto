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
    if args.help || args.host.is_none() {
        print!("{}", cli::help_text());
        return Ok(());
    }
    let host = args.host.clone().unwrap_or_default();
    if host.is_empty() {
        bail!("no target host given (-h)");
    }

    let db_dir = db::Databases::find_dir(args.db.as_deref())?;
    let databases = db::Databases::load(&db_dir)?;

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
    };

    let report = scan::run(&databases, &db_dir, &target, &opts).await?;

    let format = report::Format::parse(&args.format);
    let rendered = report::render(&report, format);
    match &args.output {
        Some(path) => {
            report::write_to(path, &rendered)?;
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
