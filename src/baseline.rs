use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, DirBuilder, File},
    io::{Read, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{DirBuilderExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rustix::fs::{open, Mode, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    scanner::{self, Algorithm, Scan},
    severity::Severity,
};

pub const FORMAT_VERSION: u32 = 1;
pub const DEFAULT_HISTORY: usize = 5;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "EncodedPath", into = "EncodedPath")]
pub struct UnixPath(pub PathBuf);

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum EncodedPath {
    Text(String),
    Raw { unix_hex: String },
}

impl From<UnixPath> for EncodedPath {
    fn from(path: UnixPath) -> Self {
        match path.0.into_os_string().into_string() {
            Ok(text) => Self::Text(text),
            Err(raw) => Self::Raw {
                unix_hex: hex::encode(raw.as_bytes()),
            },
        }
    }
}

impl TryFrom<EncodedPath> for UnixPath {
    type Error = hex::FromHexError;

    fn try_from(path: EncodedPath) -> Result<Self, Self::Error> {
        Ok(Self(match path {
            EncodedPath::Text(text) => text.into(),
            EncodedPath::Raw { unix_hex } => OsString::from_vec(hex::decode(unix_hex)?).into(),
        }))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    File,
    Symlink,
    Dir,
    Fifo,
    Socket,
    BlockDevice,
    CharDevice,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Mtime {
    pub seconds: i64,
    pub nanoseconds: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Entry {
    pub path: UnixPath,
    pub file_type: FileType,
    pub hash: Option<String>,
    pub size: u64,
    pub mtime: Mtime,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub symlink_target: Option<UnixPath>,
}

#[derive(Deserialize, Serialize)]
pub struct Baseline {
    pub format_version: u32,
    pub tool_version: String,
    pub created_at: DateTime<Utc>,
    pub paths: Vec<UnixPath>,
    pub algorithm: Algorithm,
    pub ignores: Vec<String>,
    pub severity_rules: BTreeMap<String, Severity>,
    pub history_count: usize,
    pub entries: Vec<Entry>,
}

impl Baseline {
    pub fn new(
        paths: Vec<UnixPath>,
        algorithm: Algorithm,
        ignores: Vec<String>,
        severity_rules: BTreeMap<String, Severity>,
        history_count: usize,
        scan: Scan,
    ) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").into(),
            created_at: Utc::now(),
            paths,
            algorithm,
            ignores,
            severity_rules,
            history_count,
            entries: scan.entries.into_values().collect(),
        }
    }

    fn refresh(&mut self, mut scan: Scan) {
        let unavailable = std::mem::take(&mut scan.unavailable);
        let is_unavailable = |path: &Path| path.ancestors().any(|part| unavailable.contains(part));
        for entry in self.entries.drain(..) {
            if is_unavailable(&entry.path.0) {
                scan.entries.entry(entry.path.0.clone()).or_insert(entry);
            }
        }
        self.entries = scan.entries.into_values().collect();
        self.created_at = Utc::now();
        self.tool_version = env!("CARGO_PKG_VERSION").into();
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hmac_sha256: Option<String>,
}

impl Seal {
    fn new(bytes: &[u8], key: Option<&Key>) -> Result<Self> {
        let hmac_sha256 = if let Some(key) = key {
            Some(hex::encode(mac(&key.bytes, bytes)?.finalize().into_bytes()))
        } else {
            None
        };
        Ok(Self {
            sha256: checksum(bytes),
            hmac_sha256,
        })
    }

    fn verify(&self, bytes: &[u8], key: Option<&Key>, allow_unsigned: bool) -> Result<()> {
        match (&self.hmac_sha256, key) {
            (Some(signature), Some(key)) => {
                let tag = hex::decode(signature).context("invalid HMAC encoding")?;
                mac(&key.bytes, bytes)?
                    .verify_slice(&tag)
                    .context("baseline HMAC verification failed")
            }
            (Some(_), None) => bail!("baseline is signed; supply --key to verify it"),
            (None, Some(_)) if !allow_unsigned => bail!("baseline has no HMAC signature"),
            (None, _) => Ok(()),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignatureFile {
    current: Seal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Seal>,
}

struct Key {
    path: PathBuf,
    bytes: Vec<u8>,
}

pub struct Loaded {
    pub data: Baseline,
    bytes: Vec<u8>,
    seal: Seal,
}

pub struct Store {
    pub path: PathBuf,
    key: Option<Key>,
}

impl Store {
    pub fn new(path: &Path, key: Option<&Path>) -> Result<Self> {
        let path = scanner::absolute(path)?;
        let key = key
            .map(|path| -> Result<Key> {
                let path = scanner::absolute(path)?;
                let file = open_regular(&path)?;
                let mode = file.metadata()?.mode() & 0o7777;
                warn_mode(&path, mode);
                ensure!(mode == 0o600, "key {} must have mode 0600", path.display());
                let mut bytes = Vec::new();
                file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
                ensure!(
                    !bytes.is_empty() && bytes.len() <= 1024 * 1024,
                    "key length must be between 1 byte and 1 MiB"
                );
                Ok(Key { path, bytes })
            })
            .transpose()?;
        let store = Self { path, key };
        ensure!(
            !store.key.as_ref().is_some_and(|key| store
                .artifacts()
                .iter()
                .any(|artifact| key.path.starts_with(artifact))),
            "key path overlaps baseline storage"
        );
        Ok(store)
    }

    pub fn artifacts(&self) -> Vec<PathBuf> {
        vec![
            self.path.clone(),
            self.sig_path(),
            sibling(&self.path, ".history"),
            self.work_dir(),
        ]
    }

    pub fn key_path(&self) -> Option<&Path> {
        self.key.as_ref().map(|key| key.path.as_path())
    }

    fn sig_path(&self) -> PathBuf {
        sibling(&self.path, ".sig")
    }

    fn work_dir(&self) -> PathBuf {
        sibling(&self.path, ".work")
    }

    pub fn load(&self) -> Result<Loaded> {
        self.read(false)
    }

    fn read(&self, allow_unsigned: bool) -> Result<Loaded> {
        let mut bytes = read_baseline(&self.path)?;
        // If an update publishes between these reads, retry with the latest bytes.
        for attempt in 0..2 {
            let digest = checksum(&bytes);
            let signature = open_regular(&self.sig_path())?;
            let signed: SignatureFile =
                serde_json::from_reader(signature).context("parse baseline signature")?;
            let seal = std::iter::once(signed.current)
                .chain(signed.pending)
                .find(|seal| seal.sha256 == digest);
            if let Some(seal) = seal {
                seal.verify(&bytes, self.key.as_ref(), allow_unsigned)?;
                let data: Baseline = serde_json::from_slice(&bytes).context("parse baseline")?;
                validate(&data)?;
                return Ok(Loaded { data, bytes, seal });
            }
            if attempt == 0 {
                let latest = read_baseline(&self.path)?;
                if latest == bytes {
                    break;
                }
                bytes = latest;
            }
        }
        bail!("baseline SHA-256 verification failed");
    }

    pub fn create(&self, baseline: &Baseline) -> Result<()> {
        let _lock = self.lock()?;
        ensure!(
            missing_path(&self.path)? && missing_path(&self.sig_path())?,
            "baseline or signature already exists"
        );
        let bytes = serde_json::to_vec_pretty(baseline)?;
        let seal = Seal::new(&bytes, self.key.as_ref())?;
        self.write_signature(seal, None, false)?;
        atomic_write_in(&self.path, &bytes, false, &self.work_dir())
    }

    pub fn sign(&self) -> Result<()> {
        let _lock = self.lock()?;
        let loaded = self.read(true)?;
        let seal = Seal::new(&loaded.bytes, self.key.as_ref())?;
        self.write_signature(seal, None, true)
    }

    pub fn update(&self, mut reviewed: Loaded, scan: Scan, keep: usize) -> Result<usize> {
        let _lock = self.lock()?;
        let current = self.load()?;
        ensure!(
            current.seal == reviewed.seal,
            "baseline changed during review; run update again"
        );
        reviewed.data.refresh(scan);
        reviewed.data.history_count = keep;
        let bytes = serde_json::to_vec_pretty(&reviewed.data)?;
        let seal = Seal::new(&bytes, self.key.as_ref())?;
        let history = self.archive(&reviewed, keep)?;
        self.write_signature(reviewed.seal, Some(seal.clone()), true)?;
        atomic_write_in(&self.path, &bytes, true, &self.work_dir())?;
        self.write_signature(seal, None, true)?;
        prune_history(&history, keep)?;
        Ok(reviewed.data.entries.len())
    }

    fn write_signature(&self, current: Seal, pending: Option<Seal>, replace: bool) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&SignatureFile { current, pending })?;
        atomic_write_in(&self.sig_path(), &bytes, replace, &self.work_dir())
    }

    fn lock(&self) -> Result<File> {
        let dir = self.work_dir();
        private_dir(&dir)?;
        let fd = open(
            dir.join("lock"),
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?;
        let file = File::from(fd);
        ensure!(
            file.metadata()?.is_file(),
            "baseline lock must be a regular file"
        );
        file.lock().context("lock baseline")?;
        Ok(file)
    }

    fn archive(&self, loaded: &Loaded, keep: usize) -> Result<PathBuf> {
        let dir = sibling(&self.path, ".history");
        if keep == 0 {
            return Ok(dir);
        }
        private_dir(&dir)?;
        let mut temp = tempfile::Builder::new()
            .prefix(".archive-")
            .tempdir_in(&dir)?;
        let snapshot = temp.path().join("snapshot.json");
        atomic_write(&snapshot, &loaded.bytes, false)?;
        let bytes = serde_json::to_vec_pretty(&SignatureFile {
            current: loaded.seal.clone(),
            pending: None,
        })?;
        atomic_write(&sibling(&snapshot, ".sig"), &bytes, false)?;
        let name = Utc::now().format("%Y%m%dT%H%M%S%.9fZ").to_string();
        fs::rename(temp.path(), dir.join(name)).context("publish baseline history")?;
        temp.disable_cleanup(true);
        sync_dir(&dir)?;
        Ok(dir)
    }
}

fn validate(data: &Baseline) -> Result<()> {
    ensure!(
        data.format_version == FORMAT_VERSION,
        "unsupported baseline format version {}",
        data.format_version
    );
    let valid_path =
        |path: &UnixPath| path.0.is_absolute() && !path.0.as_os_str().as_bytes().contains(&0);
    ensure!(
        !data.paths.is_empty() && data.paths.iter().all(valid_path),
        "invalid baseline scan paths"
    );
    ensure!(
        data.entries
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path)
            && data.entries.iter().all(|entry| valid_path(&entry.path)
                && data
                    .paths
                    .iter()
                    .any(|root| entry.path.0.starts_with(&root.0))),
        "invalid, duplicate, or unordered baseline entries"
    );
    Ok(())
}

fn checksum(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn mac(key: &[u8], bytes: &[u8]) -> Result<Hmac<Sha256>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).context("initialize baseline HMAC")?;
    mac.update(bytes);
    Ok(mac)
}

fn warn_mode(path: &Path, mode: u32) {
    if mode & 0o006 != 0 {
        eprintln!(
            "warning: {} is world-readable or world-writable (mode {mode:04o})",
            crate::report::display_path(path)
        );
    }
}

fn missing_path(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(err).with_context(|| format!("inspect {}", path.display())),
    }
}

fn open_regular(path: &Path) -> Result<File> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .with_context(|| format!("open {}", crate::report::display_path(path)))?;
    let file = File::from(fd);
    ensure!(
        file.metadata()?.is_file(),
        "{} must be a regular file",
        crate::report::display_path(path)
    );
    Ok(file)
}

fn read_baseline(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_regular(path)?;
    warn_mode(path, file.metadata()?.mode() & 0o7777);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn private_dir(dir: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(dir)?;
            ensure!(
                metadata.is_dir() && metadata.mode() & 0o077 == 0,
                "{} must be a private directory",
                dir.display()
            );
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("create directory {}", dir.display())),
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

pub fn atomic_write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().context("destination has no parent")?;
    atomic_write_in(path, bytes, replace, parent)
}

fn atomic_write_in(path: &Path, bytes: &[u8], replace: bool, staging: &Path) -> Result<()> {
    let mut temp = tempfile::Builder::new()
        .prefix(".fic-write-")
        .tempfile_in(staging)
        .with_context(|| format!("stage file for {}", path.display()))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)
    } else {
        temp.persist_noclobber(path)
    }
    .map_err(|err| err.error)
    .with_context(|| format!("publish {}", path.display()))?;
    sync_dir(path.parent().context("destination has no parent")?)
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?
        .sync_all()
        .with_context(|| format!("sync directory {}", dir.display()))
}

fn prune_history(dir: &Path, keep: usize) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    private_dir(dir)?;
    let mut history = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    history.sort_by_key(fs::DirEntry::file_name);
    let snapshots = history
        .into_iter()
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                chrono::NaiveDateTime::parse_from_str(name, "%Y%m%dT%H%M%S%.9fZ").is_ok()
            }) && entry.path().join("snapshot.json").is_file()
        })
        .collect::<Vec<_>>();
    let prune = snapshots.len().saturating_sub(keep);
    for entry in snapshots.into_iter().take(prune) {
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        }
    }
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_checks_original_bytes_and_requires_key() {
        let key = Key {
            path: "/test/key".into(),
            bytes: b"a test key".to_vec(),
        };
        let wrong_key = Key {
            path: "/test/key".into(),
            bytes: b"another test key".to_vec(),
        };
        let bytes = b"baseline bytes";
        let seal = Seal::new(bytes, Some(&key)).unwrap();
        assert!(seal.verify(bytes, Some(&key), false).is_ok());
        assert!(seal.verify(b"tampered", Some(&key), false).is_err());
        assert!(seal.verify(bytes, Some(&wrong_key), false).is_err());
        assert!(seal.verify(bytes, None, false).is_err());

        let unsigned = Seal::new(bytes, None).unwrap();
        assert!(unsigned.verify(bytes, Some(&key), false).is_err());
        assert!(unsigned.verify(bytes, Some(&key), true).is_ok());
    }

    #[test]
    fn verifies_both_sides_of_a_staged_update() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let key = root.join("key");
        atomic_write(&key, b"test signing key", false).unwrap();
        let store = Store::new(&root.join("baseline.json"), Some(&key)).unwrap();
        let data = Baseline::new(
            vec![UnixPath(root)],
            Algorithm::Sha256,
            Vec::new(),
            BTreeMap::new(),
            DEFAULT_HISTORY,
            Scan::default(),
        );
        store.create(&data).unwrap();
        let before = store.load().unwrap();
        let mut after = before.data;
        after.created_at += chrono::Duration::seconds(1);
        let after_bytes = serde_json::to_vec_pretty(&after).unwrap();
        let after_seal = Seal::new(&after_bytes, store.key.as_ref()).unwrap();

        store
            .write_signature(before.seal, Some(after_seal.clone()), true)
            .unwrap();
        assert_eq!(store.load().unwrap().bytes, before.bytes);
        atomic_write(&store.path, &after_bytes, true).unwrap();
        assert_eq!(store.load().unwrap().bytes, after_bytes);

        store.write_signature(after_seal, None, true).unwrap();
        atomic_write(&store.path, &before.bytes, true).unwrap();
        assert!(store.load().is_err());
    }

    #[test]
    fn rejects_unknown_format_version_even_with_valid_checksum() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let store = Store::new(&root.join("baseline.json"), None).unwrap();
        let mut data = Baseline::new(
            vec![UnixPath(root)],
            Algorithm::Sha256,
            Vec::new(),
            BTreeMap::new(),
            DEFAULT_HISTORY,
            Scan::default(),
        );
        data.format_version = FORMAT_VERSION + 1;
        store.create(&data).unwrap();
        assert!(store
            .load()
            .err()
            .unwrap()
            .to_string()
            .contains("unsupported baseline format"));
    }
}
