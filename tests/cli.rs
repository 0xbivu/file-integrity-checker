use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Command, Output},
};

fn fic(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_file-integrity-checker"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn init_and_check_detect_changes_and_exit_codes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    for name in ["modified", "deleted", "mode", "replaced"] {
        fs::write(root.join("tree").join(name), "before").unwrap();
    }
    symlink("missing", root.join("tree/link")).unwrap();

    let init = fic(
        &["init", "--path", "tree", "--baseline", "baseline.json"],
        root,
    );
    assert!(init.status.success(), "{:?}", init);
    let check = || fic(&["check", "--baseline", "baseline.json"], root);
    assert_eq!(check().status.code(), Some(0));

    fs::write(root.join("tree/modified"), "after").unwrap();
    fs::remove_file(root.join("tree/deleted")).unwrap();
    fs::write(root.join("tree/added"), "new").unwrap();
    fs::set_permissions(root.join("tree/mode"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(root.join("tree/replaced")).unwrap();
    symlink("missing", root.join("tree/replaced")).unwrap();
    fs::remove_file(root.join("tree/link")).unwrap();
    symlink("still-missing", root.join("tree/link")).unwrap();

    let result = check();
    assert_eq!(result.status.code(), Some(1), "{:?}", result);
    let text = stdout(&result);
    for (event, name) in [
        ("MODIFIED", "modified"),
        ("DELETED", "deleted"),
        ("ADDED", "added"),
        ("PERMISSIONS_CHANGED", "mode"),
        ("TYPE_CHANGED", "replaced"),
        ("SYMLINK_TARGET_CHANGED", "link"),
    ] {
        assert!(
            text.lines()
                .any(|line| line.trim_start().starts_with(event) && line.ends_with(name)),
            "{text}"
        );
    }
    fs::write(root.join("baseline.json"), "corrupt").unwrap();
    assert_eq!(check().status.code(), Some(2));
}

#[test]
fn ignores_reports_and_updates_with_history() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("tree/node_modules")).unwrap();
    fs::write(root.join("tree/keep"), "before").unwrap();
    fs::write(root.join("tree/skip.log"), "before").unwrap();
    fs::write(root.join("tree/node_modules/pkg"), "before").unwrap();

    let init = fic(
        &[
            "init",
            "--path",
            "tree",
            "--ignore",
            "*.log",
            "--ignore",
            "node_modules/",
            "--baseline",
            "tree/base.json",
        ],
        root,
    );
    assert!(init.status.success(), "{init:?}");
    let check = || {
        fic(
            &["check", "--baseline", "tree/base.json", "--format", "json"],
            root,
        )
    };
    fs::write(root.join("tree/skip.log"), "changed").unwrap();
    fs::write(root.join("tree/node_modules/pkg"), "changed").unwrap();
    assert_eq!(check().status.code(), Some(0));

    fs::write(root.join("tree/keep"), "after").unwrap();
    fs::write(root.join("tree/authorized_keys"), "test").unwrap();
    let report = check();
    assert_eq!(report.status.code(), Some(1));
    let events: Vec<serde_json::Value> = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["severity"], "HIGH");
    assert_eq!(events[1]["event_type"], "MODIFIED");

    let output = fic(
        &[
            "check",
            "--baseline",
            "tree/base.json",
            "--format",
            "jsonl",
            "--severity-min",
            "high",
            "--output",
            "report.jsonl",
        ],
        root,
    );
    assert_eq!(output.status.code(), Some(1));
    let report = fs::read_to_string(root.join("report.jsonl")).unwrap();
    assert_eq!(report.lines().count(), 1);
    assert!(report.contains("authorized_keys"));

    let declined = fic(&["update", "--baseline", "tree/base.json"], root);
    assert!(declined.status.success(), "{declined:?}");
    assert_eq!(check().status.code(), Some(1));

    for i in 0..6 {
        fs::write(root.join("tree/keep"), i.to_string()).unwrap();
        let update = fic(&["update", "--baseline", "tree/base.json", "--yes"], root);
        assert!(update.status.success(), "{update:?}");
    }
    assert_eq!(
        fs::read_dir(root.join("tree/base.json.history"))
            .unwrap()
            .count(),
        5
    );
    assert_eq!(check().status.code(), Some(0));
}

#[test]
fn verifies_signed_baselines_and_preserves_signed_history() {
    use sha2::{Digest, Sha256};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    fs::write(root.join("tree/file"), "initial").unwrap();
    fs::write(root.join("key"), b"test secret bytes").unwrap();
    let base = root.join("base.json");
    let sign = || {
        fic(
            &["baseline-sign", "--baseline", "base.json", "--key", "key"],
            root,
        )
    };
    let verify = || {
        fic(
            &["baseline-verify", "--baseline", "base.json", "--key", "key"],
            root,
        )
    };
    assert!(
        fic(&["init", "--path", "tree", "--baseline", "base.json"], root)
            .status
            .success()
    );
    assert_eq!(verify().status.code(), Some(2));

    fs::set_permissions(root.join("key"), fs::Permissions::from_mode(0o644)).unwrap();
    let blocked = sign();
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("world-readable"));
    fs::set_permissions(root.join("key"), fs::Permissions::from_mode(0o600)).unwrap();
    let signed = sign();
    assert!(signed.status.success(), "{signed:?}");
    assert!(verify().status.success());
    assert_eq!(
        fic(&["check", "--baseline", "base.json"], root)
            .status
            .code(),
        Some(2)
    );

    fs::write(root.join("tree/file"), "updated").unwrap();
    let update = fic(
        &["update", "--baseline", "base.json", "--key", "key", "--yes"],
        root,
    );
    assert!(update.status.success(), "{update:?}");
    assert!(verify().status.success());
    let prior = fs::read_dir(root.join("base.json.history"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("snapshot.json");
    let restored = fic(
        &[
            "baseline-verify",
            "--baseline",
            prior.to_str().unwrap(),
            "--key",
            "key",
        ],
        root,
    );
    assert!(restored.status.success(), "{restored:?}");

    let mut bytes = fs::read(&base).unwrap();
    bytes.push(b' ');
    fs::write(&base, &bytes).unwrap();
    assert!(String::from_utf8_lossy(&verify().stderr).contains("SHA-256 verification failed"));
    let sig_path = root.join("base.json.sig");
    let mut sig: serde_json::Value = serde_json::from_slice(&fs::read(&sig_path).unwrap()).unwrap();
    sig["current"]["sha256"] = hex::encode(Sha256::digest(&bytes)).into();
    fs::write(&sig_path, serde_json::to_vec(&sig).unwrap()).unwrap();

    let check = fic(&["check", "--baseline", "base.json", "--key", "key"], root);
    assert_eq!(check.status.code(), Some(2));
    assert!(check.stdout.is_empty());
    assert!(String::from_utf8_lossy(&check.stderr).contains("HMAC verification failed"));
}

#[test]
fn toml_defaults_and_cli_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("conf/tree")).unwrap();
    fs::write(root.join("conf/tree/file"), "initial").unwrap();
    fs::write(
        root.join("conf/fic.toml"),
        r#"
paths = ["tree"]
ignore = ["*.log"]
algorithm = "sha512"
history_count = 2

[severity]
"**/file" = "high"
"#,
    )
    .unwrap();
    let init = fic(
        &[
            "init",
            "--baseline",
            "base.json",
            "--config",
            "conf/fic.toml",
            "--algo",
            "blake3",
        ],
        root,
    );
    assert!(init.status.success(), "{init:?}");
    let data: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("base.json")).unwrap()).unwrap();
    assert_eq!(data["algorithm"], "blake3");
    assert_eq!(data["history_count"], 2);
    assert_eq!(data["ignores"][0], "*.log");
    fs::write(root.join("conf/tree/file"), "updated").unwrap();
    let check = fic(
        &["check", "--baseline", "base.json", "--severity-min", "high"],
        root,
    );
    assert_eq!(check.status.code(), Some(1));
    assert!(stdout(&check).contains("MODIFIED"));
}

#[test]
fn targeted_checks_and_parallel_hashing_preserve_unix_paths() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    for i in 0..12 {
        fs::write(root.join("tree").join(i.to_string()), "original").unwrap();
    }
    let raw_name = OsString::from_vec(b"non-utf8-\xff".to_vec());
    fs::write(root.join("tree").join(&raw_name), "raw path").unwrap();
    symlink(".", root.join("tree/cycle")).unwrap();
    let init = fic(
        &[
            "init",
            "--path",
            "tree",
            "--baseline",
            "base.json",
            "--algo",
            "sha512",
        ],
        root,
    );
    assert!(init.status.success(), "{init:?}");
    let serialized = fs::read_to_string(root.join("base.json")).unwrap();
    assert!(serialized.contains("unix_hex"));
    let value: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(value["entries"].as_array().unwrap().len(), 15);
    assert_eq!(value["entries"][1]["hash"].as_str().unwrap().len(), 128);

    for name in ["1", "2"] {
        fs::write(root.join("tree").join(name), "changed").unwrap();
    }
    let target = fic(
        &["diff", "--baseline", "base.json", "--path", "tree/1"],
        root,
    );
    assert_eq!(target.status.code(), Some(1), "{target:?}");
    let details = stdout(&target);
    assert!(details.contains("tree/1 (MODIFIED)"));
    assert!(!details.contains("tree/2"));
    for detail in ["old  hash=", "new  hash=", "  size=", "  mode=", "  mtime="] {
        assert!(details.contains(detail), "{details}");
    }

    let verify = |path| {
        fic(
            &["verify-file", "--baseline", "base.json", "--file", path],
            root,
        )
    };
    assert_eq!(verify("tree/3").status.code(), Some(0));
    assert_eq!(verify("tree/2").status.code(), Some(1));
    assert_eq!(verify("tree/cycle/3").status.code(), Some(2));
    assert_eq!(verify("tree/../base.json").status.code(), Some(2));
    fs::remove_file(root.join("tree/3")).unwrap();
    let deleted = verify("tree/3");
    assert_eq!(deleted.status.code(), Some(1));
    assert!(stdout(&deleted).contains("DELETED"));
}

#[cfg(target_os = "linux")]
#[test]
fn watch_handles_file_and_root_changes() {
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Stdio},
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    struct WatchChild(Child);
    impl Drop for WatchChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    fs::write(root.join("tree/start"), "before").unwrap();
    assert!(
        fic(&["init", "--path", "tree", "--baseline", "base.json"], root)
            .status
            .success()
    );

    let mut child = WatchChild(
        Command::new(env!("CARGO_BIN_EXE_file-integrity-checker"))
            .current_dir(root)
            .args([
                "watch",
                "--baseline",
                "base.json",
                "--format",
                "jsonl",
                "--debounce-ms",
                "60",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let (tx, rx) = mpsc::channel();
    let stderr = child.0.stderr.take().unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let log_tx = tx.clone();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let next = |kind: &str, suffix: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = Vec::new();
        loop {
            let line = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| {
                    panic!("waiting for {kind} {suffix}: {error} {received:?}")
                });
            if line.contains(kind) && line.contains(suffix) {
                return;
            }
            received.push(line);
        }
    };
    next("Watching", "baseline path");
    fs::write(root.join("tree/start"), "changed").unwrap();
    next("MODIFIED", "/tree/start");
    fs::rename(root.join("tree/start"), root.join("tree/moved")).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.len() < 2 {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("expected both rename events");
        if line.contains("DELETED") && line.contains("/tree/start") {
            seen.insert("deleted");
        }
        if line.contains("ADDED") && line.contains("/tree/moved") {
            seen.insert("added");
        }
    }
    assert_eq!(seen.len(), 2);
    fs::remove_dir_all(root.join("tree")).unwrap();
    next("DELETED", "/tree\"");
    fs::create_dir(root.join("tree")).unwrap();
    fs::write(root.join("tree/new"), "new").unwrap();
    next("ADDED", "/tree/new");
    fs::write(root.join("tree/new"), "modified new").unwrap();
    next("ADDED", "/tree/new");
}

#[test]
fn check_sends_high_webhook_events_and_counts_only_to_ai() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    assert!(
        fic(&["init", "--path", "tree", "--baseline", "base.json"], root)
            .status
            .success()
    );
    fs::write(
        root.join("tree/authorized_keys"),
        "file contents should stay local",
    )
    .unwrap();
    fs::write(root.join("tree/ordinary"), "ordinary change").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut requests = Vec::new();
        for _ in 0..2 {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("HTTP test accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let route = line.split_whitespace().nth(1).unwrap().to_owned();
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                let header = line.trim();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            requests.push((
                route,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            ));
            let body = r#"{"choices":[{"message":{"content":"Fixture summary."}}]}"#;
            write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        }
        requests
    });
    fs::write(
        root.join("fic.toml"),
        format!(
            r#"
[alerts]
webhook_url = "http://{address}/webhook"

[ai_summary]
endpoint = "http://{address}/chat"
api_key_env = "FIC_TEST_SUMMARY_TOKEN"
model = "fixture"
"#
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_file-integrity-checker"))
        .args([
            "check",
            "--baseline",
            "base.json",
            "--config",
            "fic.toml",
            "--format",
            "jsonl",
            "--ai-summary",
        ])
        .current_dir(root)
        .env("FIC_TEST_SUMMARY_TOKEN", "fixture-token")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("Fixture summary."));
    let requests = server.join().unwrap();
    assert_eq!(requests[0].0, "/webhook");
    let events = requests[0].1["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["severity"], "HIGH");
    assert!(events[0]["path"]
        .as_str()
        .unwrap()
        .ends_with("/authorized_keys"));
    assert_eq!(requests[1].0, "/chat");
    let prompt = requests[1].1["messages"][0]["content"].as_str().unwrap();
    assert!(prompt.contains("HIGH ADDED") && prompt.contains("LOW ADDED"));
    assert!(!prompt.contains("authorized_keys"));
    assert!(stdout(&output)
        .lines()
        .all(|line| serde_json::from_str::<serde_json::Value>(line).is_ok()));
}

#[test]
fn unreadable_entries_are_preserved_and_suid_overrides_config() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    let inaccessible = root.join("tree/private");
    let executable = root.join("tree/executable");
    fs::write(&inaccessible, "initial").unwrap();
    fs::write(&executable, "test").unwrap();
    fs::set_permissions(&inaccessible, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        root.join("fic.toml"),
        "[severity]\n\"**/executable\" = \"low\"\n",
    )
    .unwrap();
    let init = fic(
        &[
            "init",
            "--path",
            "tree",
            "--baseline",
            "base.json",
            "--config",
            "fic.toml",
        ],
        root,
    );
    assert!(init.status.success(), "{init:?}");
    fs::set_permissions(&inaccessible, fs::Permissions::from_mode(0o000)).unwrap();
    let unprivileged = fs::File::open(&inaccessible).is_err();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o4755)).unwrap();

    let check = fic(
        &["check", "--baseline", "base.json", "--format", "jsonl"],
        root,
    );
    assert_eq!(check.status.code(), Some(1));
    let events = stdout(&check);
    assert!(events
        .lines()
        .any(|line| line.contains("PERMISSIONS_CHANGED")
            && line.contains("executable")
            && line.contains("HIGH")));
    if unprivileged {
        assert!(!events.contains("/tree/private"));
        assert!(String::from_utf8_lossy(&check.stderr).contains("warning: skipping"));
    }
    let update = fic(&["update", "--baseline", "base.json", "--yes"], root);
    assert!(update.status.success(), "{update:?}");
    fs::set_permissions(&inaccessible, fs::Permissions::from_mode(0o600)).unwrap();
    if unprivileged {
        let verify = fic(
            &[
                "verify-file",
                "--baseline",
                "base.json",
                "--file",
                "tree/private",
            ],
            root,
        );
        assert_eq!(verify.status.code(), Some(0), "{verify:?}");
    }
}

#[test]
fn reports_restricted_directory_mode_and_preserves_unread_children() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let directory = root.join("tree/private");
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(directory.join("child"), "keep this record").unwrap();
    let init = fic(&["init", "--path", "tree", "--baseline", "base.json"], root);
    assert!(init.status.success(), "{init:?}");

    fs::set_permissions(&directory, fs::Permissions::from_mode(0o000)).unwrap();
    let check = fic(
        &["check", "--baseline", "base.json", "--format", "json"],
        root,
    );
    let update = fic(&["update", "--baseline", "base.json", "--yes"], root);
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let events: Vec<serde_json::Value> = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["event_type"], "PERMISSIONS_CHANGED");
    assert_eq!(events[0]["new_mode"], 0);
    assert!(events[0]["path"]
        .as_str()
        .unwrap()
        .ends_with("/tree/private"));
    assert!(update.status.success(), "{update:?}");
    let verify = fic(
        &[
            "verify-file",
            "--baseline",
            "base.json",
            "--file",
            "tree/private/child",
        ],
        root,
    );
    assert_eq!(verify.status.code(), Some(0), "{verify:?}");
}

#[test]
fn sends_local_syslog_and_email_with_severity_filtering() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    let init = fic(&["init", "--path", "tree", "--baseline", "base.json"], root);
    assert!(init.status.success(), "{init:?}");
    fs::write(root.join("tree/authorized_keys"), "test high event").unwrap();
    fs::write(root.join("tree/ordinary"), "test low event").unwrap();

    for (name, destination) in [
        ("logger", "FIC_TEST_SYSLOG"),
        ("sendmail", "FIC_TEST_EMAIL"),
    ] {
        let shim = root.join(name);
        fs::write(&shim, format!("#!/bin/sh\ncat >> \"${destination}\"\n")).unwrap();
        fs::set_permissions(shim, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let config = format!(
        "[alerts.email]\nto = \"fixture@example.test\"\nsendmail = {:?}\n",
        root.join("sendmail").to_str().unwrap(),
    );
    fs::write(root.join("fic.toml"), config).unwrap();
    let path = std::iter::once(root.to_owned())
        .chain(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ))
        .collect::<Vec<_>>();
    let result = Command::new(env!("CARGO_BIN_EXE_file-integrity-checker"))
        .current_dir(root)
        .args([
            "check",
            "--baseline",
            "base.json",
            "--config",
            "fic.toml",
            "--syslog",
        ])
        .env("PATH", std::env::join_paths(path).unwrap())
        .env("FIC_TEST_SYSLOG", root.join("syslog.txt"))
        .env("FIC_TEST_EMAIL", root.join("email.txt"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    let syslog = fs::read_to_string(root.join("syslog.txt")).unwrap();
    assert!(syslog.contains("/authorized_keys"));
    assert!(syslog.contains("/ordinary"));
    let email = fs::read_to_string(root.join("email.txt")).unwrap();
    assert!(email.contains("To: fixture@example.test"));
    assert!(email.contains("/authorized_keys"));
    assert!(!email.contains("/ordinary"));
}
