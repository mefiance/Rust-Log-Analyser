# RLA — Rust Log Analyser

Fast, multithreaded DevOps log interpreter written in Rust (Edition 2024), following the [Google Rust Style Guide](https://google.github.io/styleguide/rustguide.html).

**`rla`** turns noisy logs from **Docker / Compose**, **k3s / Kubernetes**, **Linux / Ubuntu OS** (`syslog`, `journalctl`, `dmesg`, `apt`/`dpkg`, `systemd`), **Git**, **Terraform / OpenTofu**, and **Helm / Helmfile** into plain-English error root causes + common fixes, condenses healthy `OK` logs into a short milestone timeline, and optionally exports structured JSON. Supports **macOS, Linux, and Windows 10 & 11** (`x86_64` and `ARM64`).

---

## Installation

### One-line install (Windows 10 & 11 — PowerShell, no Rust required)

```powershell
irm https://raw.githubusercontent.com/mefiance/Rust-Log-Analyser/main/install.ps1 | iex
```

Downloads the prebuilt statically linked `rla.exe` (`x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc`), verifies its SHA-256 checksum against `checksums.txt`, installs it to `%LOCALAPPDATA%\Programs\rla\bin`, and adds that directory to your User `PATH`. Override the tag or install directory with `$env:RLA_VERSION` or `$env:RLA_INSTALL_DIR`.

### One-line install (macOS & Linux — no Rust required)

```bash
curl -fsSL https://raw.githubusercontent.com/mefiance/Rust-Log-Analyser/main/install.sh | sh
```

*(Git Bash / MSYS2 users on Windows are directed to use `install.ps1` in PowerShell above.)*

### Install with Cargo

```bash
cargo install --git https://github.com/mefiance/Rust-Log-Analyser rla-cli
```

### Build from source

```bash
cargo install --path crates/rla-cli
# or:
cargo build --release --workspace
# Binary: ./target/release/rla (or .\target\release\rla.exe on Windows)
```

---

## Usage (`rla`)

### 1. Wrap any DevOps command

Prefix any command with `rla`. Flags after the command name are forwarded untouched:

```bash
rla docker compose logs --tail 50
rla kubectl logs my-pod --tail=100
rla journalctl -u k3s -n 200
rla dmesg
rla git log -n 20
rla git push origin main
rla terraform plan
rla helm upgrade --install my-api ./chart --debug
```

### 2. Pipe from `stdin`

```bash
docker compose logs --tail 50 | rla
kubectl logs -n kube-system coredns-abc | rla
terraform apply -json | rla
cat /var/log/syslog | rla
```

```powershell
# PowerShell (Windows 10 & 11)
Get-Content app.log | rla
```

### 3. Analyze log files directly (zero-copy `mmap`)

```bash
rla /var/log/syslog
rla /var/log/kern.log /var/log/auth.log
rla -f app.log -f worker.log
```

```powershell
# PowerShell (Windows 10 & 11)
rla C:\logs\app.log
```

### 4. Save structured JSON

Pass `-o <PATH>` to write the structured `LogReport` JSON directly, or omit it in an interactive terminal to be prompted after the summary:

```bash
# Direct export (creates parent directories automatically)
rla -o reports/docker.json docker compose logs --tail 200

# CI / non-interactive mode
rla --no-color --no-prompt -o out.json kubectl logs api-pod
```

```powershell
# PowerShell (Windows 10 & 11)
rla -o reports\docker.json docker compose logs --tail 200
```

### 5. Optional shell automation & config file (`rla setup`)

`rla` defaults to **manual mode** (it never touches your shell profile unless you opt in). To choose between manual usage and smart ripgrep-style shell wrappers:

```bash
# Interactive wizard: pick Manual vs Opt-in Automation (or --uninstall anytime)
rla setup

# Inspect active config path (~/.config/rla/config.toml or $RLA_CONFIG_PATH)
rla config

# Or load wrappers directly in your shell profile:
eval "$(rla init zsh --all)"    # bash: rla init bash --all
rla init fish --all | source    # fish
# PowerShell: Invoke-Expression (& rla init powershell --all | Out-String)
```

Wrappers only intercept non-streaming interactive log commands (`docker logs`, `docker compose logs`, `kubectl logs`, `helm`, non-interactive `terraform`). Pipes, `-f`/`--follow`, and `RLA_BYPASS=1 <cmd>` always bypass straight to the real command.

### 6. CI/CD Gate & GitHub Actions Step Summaries (`--ci`)

Use `--ci` (or `--fail-on`) in CI pipelines to fail builds on log errors, disable colors/prompts, and append a collapsible Markdown root-cause card to `$GITHUB_STEP_SUMMARY` (capped safely below GitHub's 1 MiB limit):

```yaml
- name: Analyze deploy logs
  run: rla --ci --fail-on error kubectl logs -l app=api --tail=500
```

For GitLab CI or local reports, pass `--summary-out <PATH>` and/or `--format markdown`.

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (or issues below `--fail-on` threshold; default when `--ci`/`--fail-on` is omitted) |
| `1` | Runtime error |
| `2` | Usage error (no input provided) |
| `3` | CI gate failed (`critical` or `error` threshold reached) |
| `4` | CI gate failed (`warning` threshold reached with no errors) |

---

## CLI Flags

Place `rla` flags **before** the wrapped command:

| Flag | Default | Description |
| --- | --- | --- |
| `-s, --source <TYPE>` | `auto` | Force domain parser: `auto`, `docker` (`compose`), `k3s` (`k8s`, `kubernetes`), `os` (`linux`, `ubuntu`, `systemd`, `syslog`), `git`, `terraform` (`tf`, `tofu`, `opentofu`, `terragrunt`), `helm` (`helmfile`, `chart`), or `generic` |
| `-f, --file <PATH>` | *(none)* | Explicitly read one or more log files (repeatable) |
| `-o, --out <PATH>` | *(none)* | Write full structured JSON report to `<PATH>` without prompting |
| `-t, --threads <N>` | All CPU cores | Override Rayon worker thread count |
| `--max-events <N>` | `15` | Maximum condensed healthy milestone events to display |
| `--no-color` | `false` | Disable ANSI colors (also respects `NO_COLOR`) |
| `--no-prompt` | `false` | Skip the interactive JSON export prompt |
| `--ci` | `false` | Enable CI mode (no color/prompt, default `--fail-on error`, append `$GITHUB_STEP_SUMMARY`) |
| `--fail-on <SEVERITY>` | *(none)* | Exit non-zero when issues reach `critical`, `error`, `warning` (`warn`), or `never` (`none`) |
| `--summary-out <PATH>` | *(none)* | Write a Markdown summary card to `<PATH>` |
| `--format <FORMAT>` | `text` | Stdout report format: `text` or `markdown` |
| `-h, --help` / `-V, --version` | — | Print help or version |

---

## Supported Domains

- **Docker (`docker`)**: Parses Compose service prefixes (`service  | ...`), ISO timestamps, and log levels. Detects port conflicts, `OOMKilled` (exit 137), image pull/registry auth failures, unreachable Docker daemon, `ECONNREFUSED`, DNS failures, bind-mount `EACCES`, `ENOSPC`, `SIGSEGV` (exit 139), exec format mismatches, unhealthy containers, DB auth errors, and missing env/files; collapses routine healthchecks.
- **k3s / Kubernetes (`k3s`)**: Parses `klog` (`[IWEF]mmdd ...`), containerd `logfmt`, and `kubectl` logs. Detects `CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `FailedScheduling`, readiness/liveness probe failures, `CreateContainerConfigError`, `FailedMount`/PVC binding errors, `x509` TLS errors, unreachable API server (`6443`), datastore/etcd timeouts, RBAC forbidden, and `NodeNotReady`/pressure events; collapses routine controller sync noise.
- **Linux / Ubuntu OS (`os`)**: Parses BSD `syslog`, ISO `journalctl`, `dmesg`, and `apt`/`dpkg`. Detects kernel OOM killer, `ENOSPC`, storage I/O / read-only remounts, failed `systemd` units, SSH/PAM auth failures, `apt`/`dpkg` locks and broken dependencies, segfaults, network/DNS link failures, AppArmor/permission denials, and `EMFILE` open-file limits; collapses routine CRON/PAM housekeeping.
- **Git (`git`)**: Parses `git log` commits (`commit <sha>` and `--oneline`) and operational errors (`fatal:`, `error:`, `warning:`). Detects merge/rebase conflicts, non-fast-forward rejections, SSH/HTTPS auth failures, stale `.git/index.lock`, dirty working tree collisions, detached `HEAD`, unrelated histories, declined hooks, large-file/RPC errors, and bad revisions.
- **Terraform / OpenTofu (`terraform`)**: Parses CLI text, box-drawing diagnostics (`│ Error:`), `TF_LOG` streams, and `-json` NDJSON output. Detects state locks (with lock ID extraction and `force-unlock` hint), state corruption/version mismatch, provider crashes, cloud auth expiration, IAM/403 errors, missing `init`/lockfile drift, HCL syntax/config errors, dependency cycles, 409/404 conflicts, throttling/quotas, timeouts, dependency violations, drift, and deprecations. Extracts structured plan/apply change counts, destructive (`destroy`/`replace`) actions, provider breakdowns, errored resources, and slowest resource timings; treats `terraform plan -detailed-exitcode` (`exit 2`) with clean changes as healthy and suppresses false positives inside HCL diff blocks.
- **Helm / Helmfile (`helm`)**: Parses CLI release output, `--debug` logs (`*.go:line: [debug]`), `helm lint`, and `helmfile` output. Detects stuck release locks (`pending-*`), 1 MiB Secret limit errors, unreachable cluster/auth failures, `--atomic` rollbacks, `--wait` timeouts, Go template `nil` pointers, YAML parse errors, resource ownership conflicts, immutable field patches, missing CRDs/APIs, `values.schema.json` failures, failed hooks, OCI/repo auth errors, and missing dependencies. Extracts structured operation, release, namespace, revision, status, chart version, wait timeout, resource deltas, lint counts, hook events, and failed template paths.

---

## Performance & Architecture

```text
clitool/
├── Cargo.toml            # Workspace config (opt-level=3, thin LTO, strict Clippy lints)
└── crates/
    ├── rla-core/         # Zero-copy scanner, Aho-Corasick rules, Rayon map-reduce engine
    └── rla-cli/          # Smart CLI wrapper, concurrent pipe drainer, renderer, JSON export
```

- **Zero-copy file input:** `memmap2` memory-mapped files with safe fallback for special/empty files.
- **SIMD scanning & documented `unsafe`:** `memchr` splits newline-aligned chunks; `simdutf8` validates chunks in bulk so valid UTF-8 line slices convert via `std::str::from_utf8_unchecked` with `// SAFETY:` invariants (falling back to lossy decoding on invalid UTF-8).
- **Lock-free multithreading:** Inputs `>= 64 KiB` split across Rayon worker threads into independent `ChunkAccumulator`s and merge deterministically in chunk order.
- **Windows 10 & 11 native support:** Statically linked MSVC CRT binaries (`x86_64` & `ARM64`, no Visual C++ Redistributable required), automatic UTF-8 BOM and UTF-16LE/UTF-16BE (PowerShell redirected output) transcoding with CRLF handling, Win32 ANSI virtual terminal enablement (`ENABLE_VIRTUAL_TERMINAL_PROCESSING`), `PATHEXT` lookup for `.exe`/`.cmd`/`.bat` without shell injection, and `CONIN$` interactive prompt support when piping `stdin`.

Measured on a ~4 MiB mixed Docker log corpus (`cargo bench -p rla-core --bench throughput -- --warm-up-time 1 --measurement-time 2 --sample-size 10`):
- `line_scanner/safe_per_line_utf8`: `640.18 µs` (`6.10 GiB/s`)
- `line_scanner/unsafe_simdutf8_bulk`: `479.24 µs` (`8.15 GiB/s`)
- `analyze_bytes/single_thread`: `17.89 ms` (`223.62 MiB/s`)
- `analyze_bytes/multi_thread_rayon`: `7.30 ms` (`548.10 MiB/s`, up to `836.19 MiB/s`)

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench -p rla-core --bench throughput
```

## License

[MIT](LICENSE)
