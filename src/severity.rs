use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result};
use clap::ValueEnum;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::diff::{Change, EventType};

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ValueEnum,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    #[serde(alias = "low")]
    #[default]
    Low,
    #[serde(alias = "medium")]
    Medium,
    #[serde(alias = "high")]
    High,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        })
    }
}

pub struct Rules {
    globs: GlobSet,
    levels: Vec<Severity>,
}

impl Rules {
    pub fn new(rules: &BTreeMap<String, Severity>) -> Result<Self> {
        let mut globs = GlobSetBuilder::new();
        let mut levels = Vec::new();
        for (pattern, level) in rules {
            globs.add(
                GlobBuilder::new(pattern)
                    .literal_separator(true)
                    .build()
                    .with_context(|| format!("invalid severity glob {pattern:?}"))?,
            );
            levels.push(*level);
        }
        Ok(Self {
            globs: globs.build()?,
            levels,
        })
    }

    pub fn severity(&self, change: &Change<'_>) -> Severity {
        let old = change.old.map_or(0, |entry| entry.mode);
        let new = change.new.map_or(0, |entry| entry.mode);
        if new & !old & 0o6000 != 0 {
            return Severity::High;
        }

        if let Some(level) = self
            .globs
            .matches(change.path())
            .last()
            .and_then(|i| self.levels.get(*i))
        {
            return *level;
        }
        default_severity(change.path(), change.event_type)
    }
}

fn default_severity(path: &Path, event: EventType) -> Severity {
    let critical_dirs = [
        "/etc",
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/boot",
        "/var/spool/cron",
        "/var/cron",
        "/var/at/tabs",
        "/usr/lib/cron",
        "/private/etc",
        "/private/var/spool/cron",
        "/private/var/at/tabs",
        "/usr/lib/systemd",
        "/usr/local/lib/systemd",
        "/lib/systemd",
        "/run/systemd",
    ];
    let critical_names = ["authorized_keys", "sudoers", "passwd", "shadow", "crontab"];
    let unit_types = [
        "service",
        "socket",
        "device",
        "mount",
        "automount",
        "swap",
        "target",
        "path",
        "timer",
        "slice",
        "scope",
    ];
    if critical_dirs.iter().any(|dir| path.starts_with(dir))
        || path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| critical_names.contains(&name))
        || path
            .extension()
            .and_then(|name| name.to_str())
            .is_some_and(|ext| unit_types.contains(&ext))
    {
        Severity::High
    } else if matches!(event, EventType::Added | EventType::MtimeChanged) {
        Severity::Low
    } else {
        Severity::Medium
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_defaults() {
        for (path, event, level) in [
            ("/etc/hosts", EventType::Added, Severity::High),
            ("/etcetera", EventType::Added, Severity::Low),
            ("/data/authorized_keys", EventType::Deleted, Severity::High),
            ("/data/demo.timer", EventType::Modified, Severity::High),
            (
                "/var/spool/cron/user",
                EventType::MtimeChanged,
                Severity::High,
            ),
            ("/data/file", EventType::MtimeChanged, Severity::Low),
            ("/data/file", EventType::Modified, Severity::Medium),
            ("/data/file", EventType::Deleted, Severity::Medium),
        ] {
            assert_eq!(default_severity(Path::new(path), event), level);
        }
    }
}
