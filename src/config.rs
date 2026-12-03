use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::{
    alerts::{AiSummary, Settings},
    baseline::Baseline,
    scanner::Algorithm,
    severity::{Rules, Severity},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub paths: Vec<PathBuf>,
    pub ignore: Vec<String>,
    pub algorithm: Option<Algorithm>,
    pub severity: Option<BTreeMap<String, Severity>>,
    pub history_count: Option<usize>,
    pub alerts: Settings,
    pub ai_summary: Option<AiSummary>,
}

impl Config {
    pub fn read(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let contents =
            fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
        let mut config: Self = toml::from_str(&contents)
            .with_context(|| format!("parse config {}", path.display()))?;
        let parent = path.parent().context("config path has no parent")?;
        for root in &mut config.paths {
            if root.is_relative() {
                *root = parent.join(&root);
            }
        }
        Ok(config)
    }

    pub fn rules(&self, baseline: &Baseline) -> Result<Rules> {
        Rules::new(self.severity.as_ref().unwrap_or(&baseline.severity_rules))
    }
}
