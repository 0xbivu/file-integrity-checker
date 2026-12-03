use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::mpsc,
    time::Duration,
};

use anyhow::{ensure, Result};
use notify::{
    event::{AccessKind, AccessMode},
    ErrorKind, Event as NotifyEvent, EventHandler, EventKind, RecommendedWatcher, RecursiveMode,
    Watcher, WatcherKind,
};
use notify_debouncer_mini::{new_debouncer_opt, Config, DebounceEventResult};

use crate::{
    alerts,
    baseline::{Baseline, Entry, UnixPath},
    diff,
    report::{self, Format},
    scanner::{self, Scanner},
    severity::{Rules, Severity},
};

pub struct Options<'a> {
    pub format: Format,
    pub severity_min: Severity,
    pub syslog: bool,
    pub debounce_ms: u64,
    pub color: bool,
    pub alerts: &'a alerts::Settings,
}

pub fn run(
    data: &Baseline,
    scanner: &Scanner<'_>,
    rules: &Rules,
    options: Options<'_>,
) -> Result<()> {
    let (tx, rx) = mpsc::channel::<DebounceEventResult>();
    let cfg = Config::default()
        .with_timeout(Duration::from_millis(options.debounce_ms))
        .with_notify_config(notify::Config::default().with_follow_symlinks(false));
    let mut debouncer = new_debouncer_opt::<_, WriteWatcher>(cfg, tx)?;
    let mut registered = BTreeMap::new();
    refresh_watches(debouncer.watcher(), &data.paths, &mut registered);
    ensure!(!registered.is_empty(), "no baseline paths could be watched");
    eprintln!("Watching {} baseline path(s)", data.paths.len());

    let full_scope: Vec<_> = data.paths.iter().map(|root| root.0.clone()).collect();
    let mut previous = BTreeMap::<PathBuf, Option<Entry>>::new();
    for batch in rx {
        let (targets, full_scan) = match batch {
            Ok(batch) => (
                scanner.watch_targets(batch.into_iter().map(|event| event.path)),
                false,
            ),
            Err(error) => {
                eprintln!("warning: watcher reported {error}; rescanning baseline paths");
                (full_scope.clone(), true)
            }
        };
        if targets.is_empty() {
            continue;
        }
        refresh_watches(debouncer.watcher(), &data.paths, &mut registered);
        let scan = if full_scan {
            scanner.scan()
        } else {
            scanner.scan_subtrees(&targets)
        };
        let old = targets
            .iter()
            .flat_map(|path| entries_under(&data.entries, path));
        let changes = diff::compare(old, &scan);

        let mut changed = BTreeMap::new();
        for change in &changes {
            changed.insert(change.path(), change.new);
        }
        previous.retain(|path, _| {
            changed.contains_key(path.as_path())
                || !targets.iter().any(|target| path.starts_with(target))
                || scan.unavailable(path)
        });
        let fresh: Vec<_> = changes
            .into_iter()
            .filter(|change| {
                !previous
                    .get(change.path())
                    .is_some_and(|entry| entry.as_ref() == change.new)
            })
            .collect();
        for change in &fresh {
            previous.insert(change.path().to_owned(), change.new.cloned());
        }
        if !fresh.is_empty() {
            let events = report::events(&fresh, rules);
            if events
                .iter()
                .any(|event| event.severity >= options.severity_min)
            {
                report::write(
                    io::stdout().lock(),
                    &events,
                    options.format,
                    options.severity_min,
                    options.color,
                )?;
            }
            options.alerts.emit(&events, options.syslog);
        }
    }
    anyhow::bail!("filesystem watcher disconnected")
}

fn entries_under<'a>(entries: &'a [Entry], path: &'a Path) -> impl Iterator<Item = &'a Entry> {
    let start = entries.partition_point(|entry| entry.path.0.as_path() < path);
    entries[start..]
        .iter()
        .take_while(move |entry| entry.path.0.starts_with(path))
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Registration {
    mode: RecursiveMode,
    identity: (u64, u64),
}

fn refresh_watches(
    watcher: &mut dyn Watcher,
    roots: &[UnixPath],
    registered: &mut BTreeMap<PathBuf, Registration>,
) {
    let mut desired = BTreeMap::new();
    for root in roots {
        if let Some((parent, identity)) = root
            .0
            .ancestors()
            .skip(1)
            .find_map(|path| scanner::directory_identity(path).ok().map(|id| (path, id)))
        {
            desired.entry(parent.to_owned()).or_insert(Registration {
                mode: RecursiveMode::NonRecursive,
                identity,
            });
        }
        if let Ok(identity) = scanner::directory_identity(&root.0) {
            desired.insert(
                root.0.clone(),
                Registration {
                    mode: RecursiveMode::Recursive,
                    identity,
                },
            );
        }
    }

    let mut uncovered = BTreeMap::<PathBuf, Registration>::new();
    for (path, registration) in desired {
        if !path.ancestors().skip(1).any(|ancestor| {
            uncovered
                .get(ancestor)
                .is_some_and(|entry| entry.mode == RecursiveMode::Recursive)
        }) {
            uncovered.insert(path, registration);
        }
    }
    registered.retain(|path, entry| {
        if uncovered.get(path) == Some(entry) {
            return true;
        }
        if let Err(error) = watcher.unwatch(path) {
            if !matches!(
                error.kind,
                ErrorKind::WatchNotFound | ErrorKind::PathNotFound
            ) {
                eprintln!("warning: unwatch {} ({error})", report::display_path(path));
            }
        }
        false
    });

    for (path, entry) in uncovered {
        if registered.contains_key(&path) {
            continue;
        }
        match watcher.watch(&path, entry.mode) {
            Ok(()) => {
                registered.insert(path, entry);
            }
            Err(error) => eprintln!("warning: watch {} ({error})", report::display_path(&path)),
        }
    }
}

// Discard read-access notifications before debouncing so hashing cannot retrigger itself.
struct WriteWatcher(RecommendedWatcher);

impl Watcher for WriteWatcher {
    fn new<F: EventHandler>(mut handler: F, config: notify::Config) -> notify::Result<Self> {
        let inner = RecommendedWatcher::new(
            move |result: notify::Result<NotifyEvent>| match &result {
                Ok(event) if event.need_rescan() => {
                    handler.handle_event(Err(notify::Error::generic(
                        "filesystem notification stream requested a rescan",
                    )));
                }
                Ok(event)
                    if event.kind.is_access()
                        && event.kind
                            != EventKind::Access(AccessKind::Close(AccessMode::Write)) => {}
                _ => handler.handle_event(result),
            },
            config,
        )?;
        Ok(Self(inner))
    }

    fn watch(&mut self, path: &Path, mode: RecursiveMode) -> notify::Result<()> {
        self.0.watch(path, mode)
    }

    fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
        self.0.unwatch(path)
    }

    fn kind() -> WatcherKind {
        RecommendedWatcher::kind()
    }
}
