use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, FileType as FsType, Metadata},
    io::{BufReader, Read},
    os::unix::{
        ffi::OsStringExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use clap::ValueEnum;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use rustix::fs::{open, openat, statat, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use walkdir::WalkDir;

use crate::baseline::{Entry, FileType, Mtime, UnixPath};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    #[default]
    Sha256,
    Sha512,
    Blake3,
}

#[derive(Default)]
pub struct Scan {
    pub entries: BTreeMap<PathBuf, Entry>,
    pub unavailable: BTreeSet<PathBuf>,
    pub artifact_parents: BTreeSet<PathBuf>,
}

impl Scan {
    pub fn unavailable(&self, path: &Path) -> bool {
        path.ancestors()
            .any(|ancestor| self.unavailable.contains(ancestor))
    }
}

pub fn absolute(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    if let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) {
        // Resolve explicitly named ancestors while preserving the final symlink.
        if let Ok(parent) = parent.canonicalize() {
            return Ok(parent.join(name));
        }
    }
    if absolute
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return absolute
            .canonicalize()
            .context("resolve parent components in scan path");
    }
    Ok(absolute)
}

pub struct Ignore {
    files: GlobSet,
    dirs: GlobSet,
}

impl Ignore {
    pub fn new(patterns: &[String]) -> Result<Self> {
        let mut files = GlobSetBuilder::new();
        let mut dirs = GlobSetBuilder::new();
        for original in patterns {
            let pattern = original.trim_end_matches('/');
            ensure!(!pattern.is_empty(), "empty ignore pattern");
            let glob = if pattern.contains('/') {
                pattern.to_owned()
            } else {
                format!("**/{pattern}")
            };
            let glob = GlobBuilder::new(&glob)
                .literal_separator(true)
                .build()
                .with_context(|| format!("invalid ignore pattern {original:?}"))?;
            if original.ends_with('/') {
                dirs.add(glob);
            } else {
                files.add(glob);
            }
        }
        Ok(Self {
            files: files.build()?,
            dirs: dirs.build()?,
        })
    }

    pub fn matches(&self, root: &Path, path: &Path, is_dir: bool) -> bool {
        let relative = match path.strip_prefix(root) {
            Ok(relative) if !relative.as_os_str().is_empty() => relative,
            _ => path.file_name().map_or(path, Path::new),
        };
        self.files.is_match(relative)
            || self.files.is_match(path)
            || (is_dir && (self.dirs.is_match(relative) || self.dirs.is_match(path)))
    }
}

pub struct Scanner<'a> {
    roots: &'a [UnixPath],
    algorithm: Algorithm,
    ignores: Ignore,
    artifacts: Vec<PathBuf>,
}

impl<'a> Scanner<'a> {
    pub fn new(
        roots: &'a [UnixPath],
        algorithm: Algorithm,
        patterns: &[String],
        artifacts: Vec<PathBuf>,
    ) -> Result<Self> {
        Ok(Self {
            roots,
            algorithm,
            ignores: Ignore::new(patterns)?,
            artifacts,
        })
    }

    pub fn scan(&self) -> Scan {
        let mut scan = self.empty_scan();
        let mut paths = BTreeSet::new();
        for root in self.roots {
            self.collect(&root.0, &root.0, &mut scan, &mut paths);
        }
        self.read_paths(&mut scan, paths);
        scan
    }

    pub fn watch_targets(&self, paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
        let mut targets = BTreeSet::new();
        for path in paths {
            if self
                .artifacts
                .iter()
                .any(|artifact| path.starts_with(artifact))
            {
                continue;
            }
            for root in self.roots {
                if path.starts_with(&root.0) {
                    let is_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
                    if self.in_root(&root.0, &path, is_dir) {
                        targets.insert(path.clone());
                    }
                } else if root.0.starts_with(&path) {
                    targets.insert(root.0.clone());
                }
            }
        }
        let mut scopes: BTreeSet<PathBuf> = BTreeSet::new();
        for path in targets {
            if !path
                .ancestors()
                .skip(1)
                .any(|ancestor| scopes.contains(ancestor))
            {
                scopes.insert(path);
            }
        }
        scopes.into_iter().collect()
    }

    pub fn scan_subtrees(&self, paths: &[PathBuf]) -> Scan {
        let mut scan = self.empty_scan();
        let mut candidates = BTreeSet::new();
        for target in paths {
            for root in self.roots {
                if target.starts_with(&root.0) {
                    self.collect(&root.0, target, &mut scan, &mut candidates);
                } else if root.0.starts_with(target) {
                    self.collect(&root.0, &root.0, &mut scan, &mut candidates);
                }
            }
        }
        self.read_paths(&mut scan, candidates);
        scan
    }

    pub fn selected_path(&self, path: &Path) -> Result<PathBuf> {
        let raw = std::path::absolute(path)?;
        if raw
            .components()
            .any(|part| part == std::path::Component::ParentDir)
            || !self.roots.iter().any(|root| raw.starts_with(&root.0))
        {
            return absolute(&raw);
        }
        Ok(raw)
    }

    pub fn one(&self, path: &Path) -> Result<Scan> {
        let mut scan = self.empty_scan();
        let metadata = fs::symlink_metadata(path);
        let is_dir = metadata.as_ref().is_ok_and(Metadata::is_dir);
        ensure!(
            self.includes(path, is_dir),
            "path is outside the baseline scope or ignored: {}",
            crate::report::display_path(path)
        );
        if let Err(err) = metadata {
            if missing(&err.into()) {
                return Ok(scan);
            }
        }
        match read_entry(path, self.algorithm) {
            Ok(entry) => {
                scan.entries.insert(path.to_owned(), entry);
            }
            Err(error) if missing(&error) => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("unable to verify {}", crate::report::display_path(path))
                })
            }
        }
        Ok(scan)
    }

    fn empty_scan(&self) -> Scan {
        Scan {
            artifact_parents: self
                .artifacts
                .iter()
                .filter_map(|path| path.parent().map(Path::to_owned))
                .collect(),
            ..Scan::default()
        }
    }

    fn includes(&self, path: &Path, is_dir: bool) -> bool {
        self.roots
            .iter()
            .any(|root| self.in_root(&root.0, path, is_dir))
    }

    fn in_root(&self, root: &Path, path: &Path, is_dir: bool) -> bool {
        path.starts_with(root)
            && !self
                .artifacts
                .iter()
                .any(|artifact| path.starts_with(artifact))
            && !self.ignores.matches(root, path, is_dir)
            && !path
                .ancestors()
                .skip(1)
                .take_while(|part| part.starts_with(root))
                .any(|ancestor| self.ignores.matches(root, ancestor, true))
    }

    fn collect(&self, root: &Path, target: &Path, scan: &mut Scan, paths: &mut BTreeSet<PathBuf>) {
        if let Err(error) = open_parent(target) {
            if !missing(&error) {
                skip(scan, target, &error);
            }
            return;
        }
        let items = WalkDir::new(target)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .filter_entry(|entry| self.in_root(root, entry.path(), entry.file_type().is_dir()));
        for result in items {
            match result {
                Ok(item) => {
                    paths.insert(item.into_path());
                }
                Err(error) if error.depth() == 0 && error.io_error().is_some_and(missing_io) => {}
                Err(error) => {
                    let path = error.path().unwrap_or(target);
                    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
                        && self.in_root(root, path, true)
                    {
                        paths.insert(path.to_owned());
                    }
                    skip(scan, path, &error);
                }
            }
        }
    }

    fn read_paths(&self, scan: &mut Scan, paths: BTreeSet<PathBuf>) {
        let read = |path: PathBuf| {
            let result = read_entry(&path, self.algorithm);
            (path, result)
        };
        let paths: Vec<_> = paths.into_iter().collect();
        let results: Vec<_> = if paths.len() < 8 {
            paths.into_iter().map(read).collect()
        } else {
            paths.into_par_iter().map(read).collect()
        };
        for (path, result) in results {
            match result {
                Ok(entry) => {
                    scan.entries.insert(path, entry);
                }
                Err(error) => skip(scan, &path, &error),
            }
        }
    }
}

fn missing_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn missing(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(missing_io)
            || cause
                .downcast_ref::<Errno>()
                .is_some_and(|errno| matches!(*errno, Errno::NOENT | Errno::NOTDIR | Errno::LOOP))
    })
}

fn skip(scan: &mut Scan, path: &Path, error: &dyn std::fmt::Display) {
    eprintln!(
        "warning: skipping {} ({error})",
        crate::report::display_path(path)
    );
    scan.unavailable.insert(path.to_owned());
}

fn open_parent(path: &Path) -> Result<File> {
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    let flags = access | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut fd = open("/", flags, Mode::empty())?;
    if let Some(parent) = path.parent() {
        for part in parent.components().skip(1) {
            fd = openat(&fd, part.as_os_str(), flags, Mode::empty())
                .with_context(|| format!("open directory component {:?}", part.as_os_str()))?;
        }
    }
    Ok(File::from(fd))
}

pub fn directory_identity(path: &Path) -> Result<(u64, u64)> {
    let parent = open_parent(path)?;
    let metadata = if let Some(name) = path.file_name() {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        File::from(openat(&parent, name, flags, Mode::empty())?).metadata()?
    } else {
        parent.metadata()?
    };
    Ok((metadata.dev(), metadata.ino()))
}

fn read_entry(path: &Path, algorithm: Algorithm) -> Result<Entry> {
    let before = fs::symlink_metadata(path)?;
    let kind = before.file_type();
    let mut hash = None;
    let mut symlink_target = None;
    if let Some(name) = path.file_name() {
        let parent = open_parent(path)?;
        let stat = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            stat.st_dev as u128 == u128::from(before.dev())
                && stat.st_ino as u128 == u128::from(before.ino()),
            "entry changed before scanning"
        );
        if kind.is_file() {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = File::from(openat(&parent, name, flags, Mode::empty())?);
            ensure!(
                same_file(&before, &file.metadata()?),
                "file changed before hashing"
            );
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            hash = Some(hash_reader(&mut reader, algorithm)?);
            ensure!(
                same_file(&before, &reader.get_ref().metadata()?),
                "file changed while hashing"
            );
        } else if kind.is_symlink() {
            let target = rustix::fs::readlinkat(&parent, name, Vec::new())?;
            symlink_target = Some(UnixPath(
                std::ffi::OsString::from_vec(target.into_bytes()).into(),
            ));
        }
    }
    ensure!(
        same_file(&before, &fs::symlink_metadata(path)?),
        "entry changed while scanning"
    );
    Ok(Entry {
        path: UnixPath(path.to_owned()),
        file_type: file_type(kind),
        hash,
        size: before.size(),
        mtime: Mtime {
            seconds: before.mtime(),
            nanoseconds: before.mtime_nsec(),
        },
        mode: before.mode() & 0o7777,
        uid: before.uid(),
        gid: before.gid(),
        symlink_target,
    })
}

fn file_type(kind: FsType) -> FileType {
    if kind.is_file() {
        FileType::File
    } else if kind.is_symlink() {
        FileType::Symlink
    } else if kind.is_dir() {
        FileType::Dir
    } else if kind.is_fifo() {
        FileType::Fifo
    } else if kind.is_socket() {
        FileType::Socket
    } else if kind.is_block_device() {
        FileType::BlockDevice
    } else if kind.is_char_device() {
        FileType::CharDevice
    } else {
        FileType::Other
    }
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.mode() == b.mode()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.size() == b.size()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
}

fn hash_reader(reader: &mut impl Read, algorithm: Algorithm) -> Result<String> {
    fn digest<D: Digest + std::io::Write>(reader: &mut impl Read) -> Result<String> {
        let mut digest = D::new();
        std::io::copy(reader, &mut digest)?;
        Ok(hex::encode(digest.finalize()))
    }
    match algorithm {
        Algorithm::Sha256 => digest::<Sha256>(reader),
        Algorithm::Sha512 => digest::<Sha512>(reader),
        Algorithm::Blake3 => {
            let mut digest = blake3::Hasher::new();
            std::io::copy(reader, &mut digest)?;
            Ok(digest.finalize().to_hex().to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_names_and_directory_patterns() {
        let root = Path::new("/data");
        let ignores = Ignore::new(&[
            "*.log".into(),
            "node_modules/".into(),
            "cache/*.tmp".into(),
            "/data/private".into(),
        ])
        .unwrap();
        assert!(ignores.matches(root, Path::new("/data/sub/a.log"), false));
        assert!(ignores.matches(root, Path::new("/data/node_modules"), true));
        assert!(!ignores.matches(root, Path::new("/data/node_modules"), false));
        assert!(ignores.matches(root, Path::new("/data/cache/test.tmp"), false));
        assert!(!ignores.matches(root, Path::new("/data/deep/cache/test.tmp"), false));
        assert!(ignores.matches(root, Path::new("/data/private"), false));
        assert!(Ignore::new(&["[".into()]).is_err());
    }
}
