use std::{collections::BTreeMap, path::Path};

use serde::Serialize;

use crate::{
    baseline::{Entry, FileType},
    scanner::Scan,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventType {
    Added,
    Deleted,
    Modified,
    PermissionsChanged,
    OwnerChanged,
    TypeChanged,
    SymlinkTargetChanged,
    MtimeChanged,
}

impl std::fmt::Display for EventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Added => "ADDED",
            Self::Deleted => "DELETED",
            Self::Modified => "MODIFIED",
            Self::PermissionsChanged => "PERMISSIONS_CHANGED",
            Self::OwnerChanged => "OWNER_CHANGED",
            Self::TypeChanged => "TYPE_CHANGED",
            Self::SymlinkTargetChanged => "SYMLINK_TARGET_CHANGED",
            Self::MtimeChanged => "MTIME_CHANGED",
        })
    }
}

#[derive(Debug)]
pub struct Change<'a> {
    pub event_type: EventType,
    pub old: Option<&'a Entry>,
    pub new: Option<&'a Entry>,
}

impl Change<'_> {
    pub fn path(&self) -> &Path {
        self.new
            .or(self.old)
            .map_or_else(|| Path::new(""), |entry| &entry.path.0)
    }
}

pub fn compare<'a>(old: impl IntoIterator<Item = &'a Entry>, current: &'a Scan) -> Vec<Change<'a>> {
    let mut entries = BTreeMap::<_, (Option<&Entry>, Option<&Entry>)>::new();
    for entry in old {
        entries.entry(entry.path.0.as_path()).or_default().0 = Some(entry);
    }
    for (path, entry) in &current.entries {
        entries.entry(path.as_path()).or_default().1 = Some(entry);
    }
    entries
        .into_iter()
        .filter(|(path, (_, new))| new.is_some() || !current.unavailable(path))
        .flat_map(|(_, (old, new))| compare_entry(old, new))
        .filter(|change| {
            !(change.event_type == EventType::MtimeChanged
                && change
                    .new
                    .is_some_and(|entry| entry.file_type == FileType::Dir)
                && current.artifact_parents.contains(change.path()))
        })
        .collect()
}

pub fn compare_entry<'a>(old: Option<&'a Entry>, new: Option<&'a Entry>) -> Vec<Change<'a>> {
    use EventType::*;
    let mut changes = Vec::new();
    let mut push = |event_type| {
        changes.push(Change {
            event_type,
            old,
            new,
        })
    };
    match (old, new) {
        (None, Some(_)) => push(Added),
        (Some(_), None) => push(Deleted),
        (Some(old), Some(new)) => {
            if old.file_type != new.file_type {
                push(TypeChanged);
            } else if old.hash != new.hash {
                push(Modified);
            } else if old.symlink_target != new.symlink_target {
                push(SymlinkTargetChanged);
            }
            if old.mode != new.mode {
                push(PermissionsChanged);
            }
            if (old.uid, old.gid) != (new.uid, new.gid) {
                push(OwnerChanged);
            }
            if changes.is_empty() && old.mtime != new.mtime {
                changes.push(Change {
                    event_type: MtimeChanged,
                    old: Some(old),
                    new: Some(new),
                });
            }
        }
        (None, None) => {}
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{Mtime, UnixPath};

    #[test]
    fn compares_every_event_type() {
        use EventType::*;
        let original = Entry {
            path: UnixPath("/test/file".into()),
            file_type: FileType::File,
            hash: Some("first".into()),
            mode: 0o644,
            size: 5,
            uid: 1000,
            gid: 1000,
            mtime: Mtime {
                seconds: 0,
                nanoseconds: 0,
            },
            symlink_target: None,
        };
        let kinds = |old: Option<&Entry>, new: Option<&Entry>| {
            compare_entry(old, new)
                .into_iter()
                .map(|event| event.event_type)
                .collect::<Vec<_>>()
        };
        assert_eq!(kinds(None, Some(&original)), [Added]);
        assert_eq!(kinds(Some(&original), None), [Deleted]);
        assert!(kinds(Some(&original), Some(&original)).is_empty());
        for (entry, expected) in [
            (
                Entry {
                    hash: Some("second".into()),
                    ..original.clone()
                },
                Modified,
            ),
            (
                Entry {
                    mode: 0o600,
                    ..original.clone()
                },
                PermissionsChanged,
            ),
            (
                Entry {
                    uid: 1001,
                    ..original.clone()
                },
                OwnerChanged,
            ),
            (
                Entry {
                    file_type: FileType::Symlink,
                    hash: None,
                    ..original.clone()
                },
                TypeChanged,
            ),
            (
                Entry {
                    mtime: Mtime {
                        seconds: 1,
                        nanoseconds: 0,
                    },
                    ..original.clone()
                },
                MtimeChanged,
            ),
        ] {
            assert_eq!(kinds(Some(&original), Some(&entry)), [expected]);
        }
        let link = Entry {
            file_type: FileType::Symlink,
            hash: None,
            symlink_target: Some(UnixPath("old".into())),
            ..original.clone()
        };
        let new_link = Entry {
            symlink_target: Some(UnixPath("new".into())),
            ..link.clone()
        };
        assert_eq!(kinds(Some(&link), Some(&new_link)), [SymlinkTargetChanged]);

        let mut unavailable = Scan::default();
        unavailable.unavailable.insert("/test".into());
        assert!(compare(&[original], &unavailable).is_empty());
    }
}
