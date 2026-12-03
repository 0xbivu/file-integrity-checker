# File Integrity Checker

File Integrity Checker is a Rust CLI for monitoring files, directories, and symlinks on Linux and macOS. It records a snapshot of a known-good filesystem, reports changes against that snapshot, and lets you review changes before accepting a new baseline.

Use it only on systems you own or are authorized to monitor.

## Build and install

Use stable Rust with Cargo and Clippy. From the checkout, build the release binary or install it into Cargo's binary directory.

```sh
cargo build --release --locked
./target/release/file-integrity-checker --help

# Optional installation
cargo install --locked --path .
```

## Quick start

Try a signed baseline in a temporary directory. The key is 32 random bytes with mode `0600`. Each `--path` accepts a directory, regular file, or symlink.

```sh
fic="$PWD/target/release/file-integrity-checker"
demo=$(mktemp -d)
mkdir "$demo/tree"
printf 'original\n' > "$demo/tree/example.txt"
(umask 077; head -c 32 /dev/urandom > "$demo/key")

"$fic" init --path "$demo/tree" --baseline "$demo/baseline.json" \
  --key "$demo/key" --ignore '*.log' --ignore 'node_modules/'
"$fic" check --baseline "$demo/baseline.json" --key "$demo/key"

printf 'edited\n' > "$demo/tree/example.txt"
"$fic" check --baseline "$demo/baseline.json" --key "$demo/key"
```

The first check exits **0**. The second reports `MODIFIED` and exits **1**.

## Commands

| Command | What it does |
| --- | --- |
| `init` | Scan one or more roots and create a new baseline. Repeat `--path` for multiple roots. |
| `check` | Verify the baseline and compare it with the current state. |
| `diff` | Show old and new hashes, sizes, permissions, and modification times. |
| `verify-file` | Check one file against the baseline without scanning the rest of the tree. |
| `update` | Show changes, ask for confirmation, and atomically replace the baseline. |
| `watch` | Recheck affected paths after create, modify, remove, or rename events. |
| `baseline-sign` | Add an HMAC-SHA256 signature to an existing baseline. |
| `baseline-verify` | Verify the baseline checksum and HMAC and print its timestamp and version. |

All commands support `--help`. The examples below continue the signed quick start.

### Inspect and accept changes

```sh
"$fic" diff --baseline "$demo/baseline.json" --key "$demo/key"
"$fic" diff --baseline "$demo/baseline.json" --key "$demo/key" \
  --path "$demo/tree/example.txt"
"$fic" verify-file --baseline "$demo/baseline.json" --key "$demo/key" \
  --file "$demo/tree/example.txt"
"$fic" update --baseline "$demo/baseline.json" --key "$demo/key"
```

`update --yes` accepts the displayed changes without a prompt. The previous baseline and signature are kept together in a timestamped directory under `baseline.json.history`. The default is five prior snapshots. Set `--history-count 0` to disable retention when updating a baseline.

### Write a report

```sh
"$fic" check --baseline "$demo/baseline.json" --key "$demo/key" --format json
"$fic" check --baseline "$demo/baseline.json" --key "$demo/key" \
  --format jsonl --severity-min high --output "$demo/high.jsonl"
```

Text reports group changes by severity and end with counts. Paths are sorted within each group. JSON is an array of events. JSONL has one event per line, ordered by path. Each event includes a UTC timestamp, hostname, path, severity, event type, and old and new values for hash, mode, owner, type, and symlink target. Fields without a value are `null`. Paths containing non-UTF-8 bytes use a `{"unix_hex":"…"}` object to preserve every byte.

| Exit code | `check`, `diff`, and `verify-file` |
| --- | --- |
| `0` | Comparison completed and no changes were found. |
| `1` | One or more changes were found. Changes hidden by `--severity-min` still count. |
| `2` | The comparison failed, such as when baseline verification fails. |

Warnings go to stderr. A recursive scan can report unreadable or unstable paths there while continuing to check the rest of the tree. When a directory can be inspected but its contents cannot be listed, the checker still compares the directory's own metadata. An update preserves previous records for entries it could not read. A targeted check returns **2** when it cannot read its target.

### Watch a tree

```sh
printf 'Monitored directory: %s\n' "$demo/tree"
"$fic" watch --baseline "$demo/baseline.json" --key "$demo/key" \
  --debounce-ms 350 --format jsonl
```

Create, edit, remove, or rename a file in the printed directory while the watcher runs. Use `Ctrl+C` to stop it. Use `check` to see differences that existed before watch started. Watch uses the verified baseline it loaded at startup. Restart it after accepting a new baseline. With `--format json`, watch writes one array per reported batch. Use JSONL for a continuous stream.

### Sign an existing baseline

For a baseline created without `--key`, add a signature and verify it with the same protected key.

```sh
"$fic" init --path "$demo/tree" --baseline "$demo/unsigned.json"
"$fic" baseline-sign --baseline "$demo/unsigned.json" --key "$demo/key"
"$fic" baseline-verify --baseline "$demo/unsigned.json" --key "$demo/key"
```

## Scanning and configuration

Pass `--config /path/to/fic.toml` to read TOML configuration. With the config below, `init --config /path/to/fic.toml --baseline /path/to/baseline.json` uses the configured paths, ignores, and algorithm.

```toml
paths = ["/etc", "/usr/bin", "/srv/app"]
ignore = ["*.log", "*.tmp", "node_modules/", "var/cache/**"]
algorithm = "sha256"
history_count = 5

[severity]
"/srv/app/config/**" = "high"
"/srv/app/README.md" = "low"
```

- **Precedence.** At `init`, CLI paths, ignores, and algorithm override their TOML counterparts. Subsequent commands use the scan settings recorded in the baseline. Runtime TOML can override severity rules and retention. `update --history-count` overrides both the runtime and stored retention settings.
- **Paths and globs.** Relative TOML paths resolve from the config file's directory. Relative CLI paths resolve from the working directory. A glob without a slash matches a basename at any depth. Other relative globs match paths under each root. Absolute globs match absolute paths. A trailing slash excludes matching directories and their contents.
- **Symlinks and special files.** The scanner records link targets and walks directory trees without following symlinks. It resolves explicitly named ancestors of a scan root to physical paths at initialization. Sockets, FIFOs, and devices are recorded with their type and metadata.
- **Hashing.** SHA-256 is the default. Select SHA-512 or BLAKE3 with `init --algo sha512` or `init --algo blake3`. Hashing streams regular files through a 64 KiB buffer and uses Rayon on larger scans.

### Severity

| Level | Default behavior |
| --- | --- |
| HIGH | Changes under critical system paths such as `/etc`, executable directories, `/boot`, cron and systemd paths, and names such as `authorized_keys` and `sudoers`. Adding a setuid or setgid bit is always HIGH. |
| MEDIUM | Other modifications, deletions, and permission, owner, type, or symlink target changes. |
| LOW | Other additions and mtime-only changes. |

Custom severity rules match absolute paths. If several match, the lexically last glob wins. An added setuid or setgid bit takes precedence over custom rules.

## Alerts and AI summaries

`check` and `watch` can write events to syslog through the local `logger` command. Enable it with `--syslog` or `alerts.syslog = true`. Webhook, Telegram, and email alerts send HIGH events. Enable any destinations you use in the TOML config.

```toml
[alerts]
syslog = true
webhook_url = "https://monitor.example.net/file-integrity"
webhook_token_env = "FIC_WEBHOOK_TOKEN"

[alerts.telegram]
bot_token_env = "FIC_TELEGRAM_BOT_TOKEN"
chat_id = "123456789"

[alerts.email]
to = "ops@example.net"
sendmail = "/usr/sbin/sendmail"

[ai_summary]
endpoint = "https://llm.example.net/v1/chat/completions"
model = "your-model"
api_key_env = "FIC_LLM_API_KEY"
```

The webhook receives a JSON object with an `events` array. Telegram and email receive a compact text report with changed paths. Email uses a configured sendmail-compatible program. Put secrets in the named environment variables. Alert delivery errors appear as warnings while the check exit code describes the filesystem result.

To request a summary from a Chat Completions-compatible endpoint, pass `--ai-summary` to `check`.

```sh
"$fic" check --config /path/to/fic.toml --baseline "$demo/baseline.json" \
  --key "$demo/key" --ai-summary
```

The endpoint receives counts grouped by event type and severity. The generated text goes to stderr and leaves JSON and JSONL stdout parseable.

## Automation

These examples assume the binary is installed at `/usr/local/bin/file-integrity-checker` and the monitoring account can read the scan roots, baseline, signature, and key. Schedule checks against a reviewed baseline.

### Cron

```cron
15 * * * * /usr/local/bin/file-integrity-checker check --baseline /var/lib/file-integrity/base.json --key /var/lib/file-integrity/key --syslog
```

### systemd

Save the service as `/etc/systemd/system/file-integrity-check.service`. Set `User=` to your monitoring account.

```ini
[Unit]
Description=Check file integrity against the signed baseline

[Service]
Type=oneshot
User=fic
ExecStart=/usr/local/bin/file-integrity-checker check --baseline /var/lib/file-integrity/base.json --key /var/lib/file-integrity/key --syslog
SuccessExitStatus=1
```

Save the timer as `/etc/systemd/system/file-integrity-check.timer` and enable it with `sudo systemctl enable --now file-integrity-check.timer`. `SuccessExitStatus=1` lets systemd treat a completed check with changes as a successful run.

```ini
[Unit]
Description=Run the file integrity check hourly

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
```

## Baseline security

- **Protect the snapshot and key.** Keep the baseline and its `.sig` read-only or off-machine when practical. Keep the key separately with mode `0600`. Store keys, machine baselines, and reports outside source control. A baseline or key that is world-readable or world-writable triggers a warning. Keys with a mode other than `0600` are rejected.
- **Use HMAC for authenticity.** The detached signature file contains the complete baseline's SHA-256 checksum and an optional HMAC. An attacker who can edit the unsigned baseline and its sidecar can recompute the checksum. Supply `--key` for each authenticating check. The version guards format compatibility. Use the creation timestamp and a trusted external record to detect rollback to an older signed snapshot.
- **Keep tool output out of scan roots.** The checker excludes the active baseline, signature, staging, and history paths and suppresses mtime-only changes on their immediate parent. Keep generated reports outside monitored paths or ignore them explicitly. Baseline writes stage and sync files before atomic rename. Updates hold a lock in `baseline.json.work` and preserve the previous snapshot and signature as a pair.

## Development checks

```sh
cargo fmt --check
cargo build --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --release --locked
```

The test suite uses temporary files, a live Linux file watcher, and local alert fixtures. It covers comparison events, scan and report settings, symlinks and non-UTF-8 paths, unreadable entries, baseline tampering, staged updates, history retention, and alert request formats. The implementation forbids unsafe Rust.

## Credits

Built by 0xbivu with OpenAI Codex.
