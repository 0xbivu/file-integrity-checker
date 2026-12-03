use std::{io::Write, path::Path};

use anyhow::Result;
use chrono::{DateTime, Utc};
use clap::ValueEnum;
use colored::Colorize;
use serde::Serialize;

use crate::{
    baseline::{Entry, FileType, UnixPath},
    diff::{Change, EventType},
    severity::{Rules, Severity},
};

#[derive(Clone, Copy, Default, ValueEnum)]
pub enum Format {
    #[default]
    Text,
    Json,
    Jsonl,
}

#[derive(Serialize)]
struct Owner {
    uid: u32,
    gid: u32,
}

#[derive(Serialize)]
pub struct Event<'a> {
    timestamp: DateTime<Utc>,
    hostname: String,
    pub severity: Severity,
    pub event_type: EventType,
    path: &'a UnixPath,
    old_hash: Option<&'a str>,
    new_hash: Option<&'a str>,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
    old_owner: Option<Owner>,
    new_owner: Option<Owner>,
    old_type: Option<FileType>,
    new_type: Option<FileType>,
    old_symlink_target: Option<&'a UnixPath>,
    new_symlink_target: Option<&'a UnixPath>,
}

impl Event<'_> {
    pub fn path(&self) -> &Path {
        &self.path.0
    }
}

pub fn events<'a>(changes: &[Change<'a>], rules: &Rules) -> Vec<Event<'a>> {
    let timestamp = Utc::now();
    let host = rustix::system::uname();
    let hostname = host.nodename().to_string_lossy();
    changes
        .iter()
        .filter_map(|change| {
            let old = change.old;
            let new = change.new;
            let owner = |entry: &Entry| Owner {
                uid: entry.uid,
                gid: entry.gid,
            };
            Some(Event {
                timestamp,
                hostname: hostname.to_string(),
                severity: rules.severity(change),
                event_type: change.event_type,
                path: &new.or(old)?.path,
                old_hash: old.and_then(|entry| entry.hash.as_deref()),
                new_hash: new.and_then(|entry| entry.hash.as_deref()),
                old_mode: old.map(|entry| entry.mode),
                new_mode: new.map(|entry| entry.mode),
                old_owner: old.map(owner),
                new_owner: new.map(owner),
                old_type: old.map(|entry| entry.file_type),
                new_type: new.map(|entry| entry.file_type),
                old_symlink_target: old.and_then(|entry| entry.symlink_target.as_ref()),
                new_symlink_target: new.and_then(|entry| entry.symlink_target.as_ref()),
            })
        })
        .collect()
}

pub fn write(
    mut out: impl Write,
    events: &[Event<'_>],
    format: Format,
    minimum: Severity,
    color: bool,
) -> Result<()> {
    let visible = || events.iter().filter(|event| event.severity >= minimum);
    match format {
        Format::Text => {
            let mut counts = [0; 3];
            for (idx, level) in [Severity::High, Severity::Medium, Severity::Low]
                .into_iter()
                .enumerate()
            {
                for event in visible().filter(|event| event.severity == level) {
                    if counts[idx] == 0 {
                        let label = level.to_string();
                        if color {
                            let styled = match level {
                                Severity::High => label.red().bold(),
                                Severity::Medium => label.yellow().bold(),
                                Severity::Low => label.cyan().bold(),
                            };
                            writeln!(out, "{styled}")?;
                        } else {
                            writeln!(out, "{label}")?;
                        }
                    }
                    counts[idx] += 1;
                    writeln!(out, "  {} {}", event.event_type, display_path(event.path()))?;
                }
            }
            let shown: usize = counts.iter().sum();
            writeln!(
                out,
                "{} change(s) ({} high, {} medium, {} low shown; {} hidden)",
                events.len(),
                counts[0],
                counts[1],
                counts[2],
                events.len() - shown
            )?;
        }
        Format::Json => {
            serde_json::to_writer_pretty(&mut out, &visible().collect::<Vec<_>>())?;
            writeln!(out)?;
        }
        Format::Jsonl => {
            for event in visible() {
                serde_json::to_writer(&mut out, event)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

pub fn display_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut display = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        for character in chunk.valid().chars() {
            if character.is_control() || character == '\\' {
                display.extend(character.escape_default());
            } else {
                display.push(character);
            }
        }
        for byte in chunk.invalid() {
            use std::fmt::Write;
            let _ = write!(display, "\\x{byte:02x}");
        }
    }
    display
}

pub fn details(mut out: impl Write, changes: &[Change<'_>]) -> Result<()> {
    for group in changes.chunk_by(|a, b| a.path() == b.path()) {
        if let Some(change) = group.first() {
            let types = group
                .iter()
                .map(|change| change.event_type.to_string())
                .collect::<Vec<_>>();
            writeln!(
                out,
                "{} ({})",
                display_path(change.path()),
                types.join(", ")
            )?;
            write_details(&mut out, "old", change.old)?;
            write_details(&mut out, "new", change.new)?;
        }
    }
    writeln!(out, "{} change(s)", changes.len())?;
    out.flush()?;
    Ok(())
}

fn write_details(out: &mut impl Write, label: &str, entry: Option<&Entry>) -> Result<()> {
    if let Some(entry) = entry {
        let mtime = u32::try_from(entry.mtime.nanoseconds)
            .ok()
            .and_then(|ns| DateTime::from_timestamp(entry.mtime.seconds, ns))
            .map_or_else(
                || format!("{}.{:09}", entry.mtime.seconds, entry.mtime.nanoseconds),
                |time| time.to_rfc3339(),
            );
        writeln!(
            out,
            "  {label}  hash={}  size={}  mode={:04o}  mtime={mtime}",
            entry.hash.as_deref().unwrap_or("-"),
            entry.size,
            entry.mode
        )?;
    } else {
        writeln!(out, "  {label}  absent")?;
    }
    Ok(())
}
