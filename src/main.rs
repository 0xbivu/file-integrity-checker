#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod alerts;
mod baseline;
mod cli;
mod config;
mod diff;
mod error;
mod report;
mod scanner;
mod severity;
mod watch;

use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{ensure, Result};
use clap::Parser;

use crate::{
    baseline::{Baseline, Store, UnixPath, DEFAULT_HISTORY},
    cli::{BaselineInput, Cli, Command},
    config::Config,
    report::Format,
    scanner::Scanner,
    severity::{Rules, Severity},
};

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(changed) => {
            if changed {
                error::CHANGES
            } else {
                error::CLEAN
            }
        }
        Err(err) => {
            eprintln!("error: {err:#}");
            error::error()
        }
    }
}

impl BaselineInput {
    fn store(&self) -> Result<Store> {
        Store::new(&self.baseline, self.key.as_deref())
    }
}

fn scanner_for(data: &Baseline, artifacts: Vec<PathBuf>) -> Result<Scanner<'_>> {
    Scanner::new(&data.paths, data.algorithm, &data.ignores, artifacts)
}

fn matching_entry<'a>(data: &'a Baseline, path: &Path) -> Option<&'a baseline::Entry> {
    let index = data
        .entries
        .binary_search_by(|entry| entry.path.0.as_path().cmp(path))
        .ok()?;
    data.entries.get(index)
}

fn output_path(
    output: Option<PathBuf>,
    store: &Store,
    artifacts: &mut Vec<PathBuf>,
) -> Result<Option<PathBuf>> {
    let Some(path) = output else { return Ok(None) };
    let path = scanner::absolute(&path)?;
    ensure!(
        !artifacts.iter().any(|artifact| path.starts_with(artifact))
            && store.key_path() != Some(path.as_path()),
        "report destination overlaps baseline or key storage"
    );
    artifacts.push(path.clone());
    Ok(Some(path))
}

fn confirm() -> Result<bool> {
    eprint!("Update baseline? [y/N] ");
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(matches!(
        input.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn run(cli: Cli) -> Result<bool> {
    let config = Config::read(cli.config.as_deref())?;
    let stdout = io::stdout();
    let color = stdout.is_terminal();
    match cli.command {
        Command::Init {
            input,
            path,
            algo,
            ignore,
        } => {
            let store = input.store()?;
            let roots = if path.is_empty() { config.paths } else { path };
            ensure!(
                !roots.is_empty(),
                "supply at least one --path or set paths in the config"
            );
            let mut paths = roots
                .iter()
                .map(|path| scanner::absolute(path).map(UnixPath))
                .collect::<Result<Vec<_>>>()?;
            paths.sort();
            paths.dedup();
            for root in &paths {
                if let Err(error) = std::fs::symlink_metadata(&root.0) {
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) {
                        eprintln!(
                            "warning: scan path {} does not exist",
                            report::display_path(&root.0)
                        );
                    }
                }
            }
            let algo = algo.or(config.algorithm).unwrap_or_default();
            let ignore = if ignore.is_empty() {
                config.ignore
            } else {
                ignore
            };
            let severity = config.severity.unwrap_or_default();
            Rules::new(&severity)?;
            let scan = Scanner::new(&paths, algo, &ignore, store.artifacts())?.scan();
            let data = Baseline::new(
                paths,
                algo,
                ignore,
                severity,
                config.history_count.unwrap_or(DEFAULT_HISTORY),
                scan,
            );
            store.create(&data)?;
            println!("Created baseline with {} entries", data.entries.len());
            Ok(false)
        }
        Command::Check {
            input,
            format,
            output,
            severity_min,
            syslog,
            ai_summary,
        } => {
            let summary = if ai_summary {
                Some(config.ai_summary.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("--ai-summary requires an [ai_summary] config section")
                })?)
            } else {
                None
            };
            let store = input.store()?;
            let mut artifacts = store.artifacts();
            let output = output_path(output, &store, &mut artifacts)?;
            let data = store.load()?.data;
            let current = scanner_for(&data, artifacts)?.scan();
            let old = data
                .entries
                .iter()
                .filter(|entry| output.as_deref() != Some(entry.path.0.as_path()));
            let changes = diff::compare(old, &current);
            let events = report::events(&changes, &config.rules(&data)?);
            if let Some(output) = output {
                let mut bytes = Vec::new();
                report::write(&mut bytes, &events, format, severity_min, false)?;
                baseline::atomic_write(&output, &bytes, true)?;
            } else {
                report::write(stdout.lock(), &events, format, severity_min, color)?;
            }
            config.alerts.emit(&events, syslog);
            if let Some(summary) = summary {
                summary.print(&events);
            }
            Ok(!changes.is_empty())
        }
        Command::Update {
            input,
            yes,
            history_count,
        } => {
            let store = input.store()?;
            let loaded = store.load()?;
            let current = scanner_for(&loaded.data, store.artifacts())?.scan();
            let changes = diff::compare(&loaded.data.entries, &current);
            let events = report::events(&changes, &config.rules(&loaded.data)?);
            report::write(stdout.lock(), &events, Format::Text, Severity::Low, color)?;
            if !changes.is_empty() && (yes || confirm()?) {
                let keep = history_count
                    .or(config.history_count)
                    .unwrap_or(loaded.data.history_count);
                let count = store.update(loaded, current, keep)?;
                println!("Updated baseline with {count} entries");
            }
            Ok(false)
        }
        Command::Diff { input, path } => {
            let store = input.store()?;
            let data = store.load()?.data;
            let scanner = scanner_for(&data, store.artifacts())?;
            if let Some(path) = path {
                let path = scanner.selected_path(&path)?;
                let current = scanner.one(&path)?;
                let changes = diff::compare(matching_entry(&data, &path), &current);
                report::details(stdout.lock(), &changes)?;
                Ok(!changes.is_empty())
            } else {
                let current = scanner.scan();
                let changes = diff::compare(&data.entries, &current);
                report::details(stdout.lock(), &changes)?;
                Ok(!changes.is_empty())
            }
        }
        Command::VerifyFile { input, file } => {
            let store = input.store()?;
            let data = store.load()?.data;
            let scanner = scanner_for(&data, store.artifacts())?;
            let path = scanner.selected_path(&file)?;
            let current = scanner.one(&path)?;
            let old = matching_entry(&data, &path);
            ensure!(
                old.is_some() || current.entries.contains_key(&path),
                "path is absent from the baseline and filesystem: {}",
                report::display_path(&path)
            );
            let changes = diff::compare(old, &current);
            let events = report::events(&changes, &config.rules(&data)?);
            if events.is_empty() {
                println!("Verified {}", report::display_path(&path));
            } else {
                report::write(stdout.lock(), &events, Format::Text, Severity::Low, color)?;
            }
            Ok(!changes.is_empty())
        }
        Command::Watch {
            input,
            format,
            severity_min,
            syslog,
            debounce_ms,
        } => {
            let store = input.store()?;
            let data = store.load()?.data;
            let scanner = scanner_for(&data, store.artifacts())?;
            watch::run(
                &data,
                &scanner,
                &config.rules(&data)?,
                watch::Options {
                    format,
                    severity_min,
                    syslog,
                    debounce_ms,
                    color,
                    alerts: &config.alerts,
                },
            )?;
            Ok(false)
        }
        Command::BaselineSign(input) => {
            Store::new(&input.baseline, Some(&input.key))?.sign()?;
            println!("Signed baseline");
            Ok(false)
        }
        Command::BaselineVerify(input) => {
            let data = Store::new(&input.baseline, Some(&input.key))?.load()?.data;
            println!(
                "Verified baseline format v{}, created {}",
                data.format_version,
                data.created_at.to_rfc3339()
            );
            Ok(false)
        }
    }
}
