# fvr — Fast Config File Verifier

Standalone Cargo-style pre-commit verifier for **YAML** (Docker Compose, Kubernetes, GitHub Actions, generic) and **Dockerfiles**, with safe `--fix` patching and parallel Rayon scanning.

Lives in its own Cargo workspace (`fvr/`) independent of `rla`.

## Build

```bash
cargo build --manifest-path fvr/Cargo.toml --release --workspace
# Binary: ./fvr/target/release/fvr
```

## Usage

```bash
fvr                         # scan current directory
fvr compose.yml Dockerfile  # scan explicit files/directories
fvr --staged                # scan only Git staged config files
fvr --fix --dry-run         # preview safe auto-fixes without modifying files
fvr --fix                   # apply safe auto-fixes in place
fvr --interactive           # prompt to apply safe fixes (and re-stage clean staged files)
fvr --fail-on warning       # fail CI/pre-commit hooks on warnings too
fvr --format json           # emit structured ScanSummary JSON
```

## Git Pre-Commit Hook

Install `fvr` as a safe, idempotent `.git/hooks/pre-commit` check (preserves existing shell hooks, refuses to overwrite non-shell hooks unless `--force` is passed):

```bash
fvr hook install                       # interactive safe-fix prompts, fails on error
fvr hook install --fail-on warning     # stricter pre-commit gate
fvr hook install --no-interactive      # never prompt (CI/automated environments)
fvr hook status                        # inspect hook installation state
fvr hook uninstall                     # remove only the fvr block
FVR_SKIP=1 git commit -m "wip"         # bypass once
```

## Checks (`v0.2.0`)

- **File hygiene:** CRLF line endings (auto-fix), missing trailing newline (auto-fix), trailing whitespace (auto-fix), hardcoded secret leaks (AWS keys, GitHub/Slack tokens, PEM private keys, literal secret assignments — values are never echoed).
- **YAML:** tab indentation (auto-fix), unclosed quotes, unbalanced flow brackets, missing space after `:` (auto-fix), duplicate keys per document/scope, block-scalar-aware skipping, Compose/Kubernetes/GitHub Actions typo keys (auto-fix), missing `apiVersion`/`kind`, unpinned `:latest` images, `privileged: true`, unpinned `@main`/`@master` actions.
- **Dockerfile:** unknown instruction typos (auto-fix), lowercase instructions (auto-fix), missing `FROM`, multiline `\` continuations, unpinned base images, `apt-get install` cache bloat / missing `-y`, `ADD` vs `COPY`, missing non-root `USER` (skipping final `FROM scratch` stages).

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Passed (or issues below `--fail-on` threshold) |
| `1` | Runtime error |
| `3` | Error or critical diagnostic detected |
| `4` | Warning-only diagnostic detected under `--fail-on warning` |

## Development

```bash
cargo fmt --manifest-path fvr/Cargo.toml --all -- --check
cargo clippy --manifest-path fvr/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path fvr/Cargo.toml --workspace
```

## License

[MIT](../LICENSE)
