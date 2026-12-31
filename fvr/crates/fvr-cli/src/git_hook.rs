use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;
use fvr_core::ConfigFormat;

use crate::cli::FailThreshold;

const HOOK_START: &str = "# >>> fvr pre-commit hook >>>";
const HOOK_END: &str = "# <<< fvr pre-commit hook <<<";
const HOOK_HEADER: &str = "#!/bin/sh\nset -e\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpsertOutcome {
    Created(String),
    Updated(String),
    Appended(String),
    ReplacedWithBackup(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveOutcome {
    NotInstalled,
    DeleteFile,
    KeepContent(String),
}

pub fn git_repo_root(cwd: &Path) -> anyhow::Result<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .output()
        .context("failed to execute `git rev-parse --show-toplevel`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("not inside a Git repository: {}", stderr.trim());
    }
    let raw = String::from_utf8(output.stdout)
        .context("`git rev-parse --show-toplevel` returned non-UTF-8 output")?;
    Ok(PathBuf::from(raw.trim()))
}

pub fn git_hooks_dir(cwd: &Path) -> anyhow::Result<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--git-path", "hooks"])
        .current_dir(cwd)
        .output()
        .context("failed to execute `git rev-parse --git-path hooks`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("failed to locate Git hooks directory: {}", stderr.trim());
    }
    let raw = String::from_utf8(output.stdout)
        .context("`git rev-parse --git-path hooks` returned non-UTF-8 output")?;
    let path = PathBuf::from(raw.trim());
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(cwd.join(path))
    }
}

pub fn staged_config_files(cwd: &Path) -> anyhow::Result<(PathBuf, Vec<PathBuf>)> {
    let repo_root = git_repo_root(cwd)?;
    let output = Command::new("git")
        .args([
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ])
        .current_dir(&repo_root)
        .output()
        .context("failed to execute `git diff --cached`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("failed to list staged Git files: {}", stderr.trim());
    }

    let mut files = Vec::new();
    for entry in output.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(rel) = std::str::from_utf8(entry) else {
            continue;
        };
        let full = repo_root.join(rel);
        if full.is_file() && ConfigFormat::detect_from_path(&full).is_some() {
            files.push(full);
        }
    }
    files.sort();
    files.dedup();
    Ok((repo_root, files))
}

pub fn has_unstaged_changes(repo_root: &Path, path: &Path) -> anyhow::Result<bool> {
    let status = Command::new("git")
        .args(["diff", "--quiet", "--"])
        .arg(path)
        .current_dir(repo_root)
        .status()
        .with_context(|| format!("failed to check unstaged diff for `{}`", path.display()))?;
    match status.code() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        other => anyhow::bail!(
            "`git diff --quiet` failed for `{}` with exit code {other:?}",
            path.display()
        ),
    }
}

pub fn stage_files(repo_root: &Path, paths: &[PathBuf]) -> anyhow::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let output = Command::new("git")
        .args(["add", "--"])
        .args(paths)
        .current_dir(repo_root)
        .output()
        .context("failed to execute `git add`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("failed to stage fixed files: {}", stderr.trim());
    }
    Ok(())
}

pub fn render_hook_block(fvr_exe: &Path, fail_on: FailThreshold, interactive: bool) -> String {
    let quoted_exe = posix_single_quote(&fvr_exe.to_string_lossy());
    let interactive_flag = if interactive { " --interactive" } else { "" };
    let threshold = fail_on.as_str();
    format!(
        "{HOOK_START}\n\
if [ \"${{FVR_SKIP:-0}}\" = \"1\" ]; then\n\
  exit 0\n\
fi\n\
if command -v fvr >/dev/null 2>&1; then\n\
  FVR_BIN=\"$(command -v fvr)\"\n\
else\n\
  FVR_BIN={quoted_exe}\n\
fi\n\
\"$FVR_BIN\" --staged --fail-on {threshold}{interactive_flag}\n\
{HOOK_END}"
    )
}

pub fn upsert_hook_content(
    existing: Option<&str>,
    block: &str,
    force: bool,
) -> anyhow::Result<UpsertOutcome> {
    let Some(text) = existing else {
        return Ok(UpsertOutcome::Created(format!("{HOOK_HEADER}\n{block}\n")));
    };

    if let (Some(start), Some(end_marker)) = (text.find(HOOK_START), text.find(HOOK_END))
        && start <= end_marker
    {
        let end = end_marker + HOOK_END.len();
        let before = &text[..start];
        let after = &text[end..];
        let mut updated = String::with_capacity(before.len() + block.len() + after.len() + 1);
        updated.push_str(before);
        updated.push_str(block);
        updated.push_str(after);
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        return Ok(UpsertOutcome::Updated(updated));
    }

    if is_compatible_shell_hook(text) {
        let mut appended = text.to_owned();
        if !appended.is_empty() && !appended.ends_with('\n') {
            appended.push('\n');
        }
        if !appended.trim().is_empty() {
            appended.push('\n');
        }
        appended.push_str(block);
        appended.push('\n');
        return Ok(UpsertOutcome::Appended(appended));
    }

    if !force {
        anyhow::bail!(
            "existing non-shell pre-commit hook found; add `fvr --staged` to it manually or re-run with `--force` (saves backup to `pre-commit.fvr.bak`)"
        );
    }

    Ok(UpsertOutcome::ReplacedWithBackup(format!(
        "{HOOK_HEADER}\n{block}\n"
    )))
}

pub fn remove_hook_block(existing: &str) -> RemoveOutcome {
    let (Some(start), Some(end_marker)) = (existing.find(HOOK_START), existing.find(HOOK_END))
    else {
        return RemoveOutcome::NotInstalled;
    };
    if start > end_marker {
        return RemoveOutcome::NotInstalled;
    }

    let end = end_marker + HOOK_END.len();
    let after = existing[end..]
        .strip_prefix('\n')
        .unwrap_or(&existing[end..]);
    let combined = format!("{}{}", existing[..start].trim_end_matches('\n'), {
        if after.trim().is_empty() {
            String::new()
        } else {
            format!("\n\n{}", after.trim_start_matches('\n'))
        }
    });

    let remaining_meaningful = combined.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && trimmed != "#!/bin/sh" && trimmed != "set -e"
    });

    if !remaining_meaningful {
        RemoveOutcome::DeleteFile
    } else {
        RemoveOutcome::KeepContent(format!("{}\n", combined.trim_end()))
    }
}

pub fn install_hook(
    cwd: &Path,
    fail_on: FailThreshold,
    interactive: bool,
    force: bool,
) -> anyhow::Result<()> {
    let hooks_dir = git_hooks_dir(cwd)?;
    fs::create_dir_all(&hooks_dir).with_context(|| {
        format!(
            "failed to create Git hooks directory `{}`",
            hooks_dir.display()
        )
    })?;

    let hook_path = hooks_dir.join("pre-commit");
    let existing = match fs::read_to_string(&hook_path) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to read existing hook `{}`", hook_path.display())
            });
        }
    };

    let fvr_exe = std::env::current_exe().context("failed to determine current fvr binary path")?;
    let block = render_hook_block(&fvr_exe, fail_on, interactive);
    let outcome = upsert_hook_content(existing.as_deref(), &block, force)?;

    let (action, content) = match outcome {
        UpsertOutcome::Created(c) => ("Installed", c),
        UpsertOutcome::Updated(c) => ("Updated", c),
        UpsertOutcome::Appended(c) => ("Appended fvr check to", c),
        UpsertOutcome::ReplacedWithBackup(c) => {
            if let Some(prev) = &existing {
                let backup_path = hooks_dir.join("pre-commit.fvr.bak");
                fs::write(&backup_path, prev).with_context(|| {
                    format!(
                        "failed to back up existing hook to `{}`",
                        backup_path.display()
                    )
                })?;
                println!(
                    "Backed up previous pre-commit hook to {}",
                    backup_path.display()
                );
            }
            ("Replaced (with backup)", c)
        }
    };

    fs::write(&hook_path, content)
        .with_context(|| format!("failed to write hook `{}`", hook_path.display()))?;
    make_executable(&hook_path)?;

    println!("{action} pre-commit hook at {}", hook_path.display());
    println!("Bypass once anytime with: FVR_SKIP=1 git commit ...");
    Ok(())
}

pub fn uninstall_hook(cwd: &Path) -> anyhow::Result<()> {
    let hooks_dir = git_hooks_dir(cwd)?;
    let hook_path = hooks_dir.join("pre-commit");
    let existing = match fs::read_to_string(&hook_path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            println!("No pre-commit hook found at {}", hook_path.display());
            return Ok(());
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read hook `{}`", hook_path.display()));
        }
    };

    match remove_hook_block(&existing) {
        RemoveOutcome::NotInstalled => {
            println!("fvr hook is not installed in {}", hook_path.display());
        }
        RemoveOutcome::DeleteFile => {
            fs::remove_file(&hook_path)
                .with_context(|| format!("failed to remove hook `{}`", hook_path.display()))?;
            println!("Removed pre-commit hook at {}", hook_path.display());
        }
        RemoveOutcome::KeepContent(rest) => {
            fs::write(&hook_path, rest)
                .with_context(|| format!("failed to update hook `{}`", hook_path.display()))?;
            println!(
                "Removed fvr block from {} (existing hook preserved)",
                hook_path.display()
            );
        }
    }
    Ok(())
}

pub fn print_hook_status(cwd: &Path) -> anyhow::Result<()> {
    let hooks_dir = git_hooks_dir(cwd)?;
    let hook_path = hooks_dir.join("pre-commit");
    println!("hooks_dir = {}", hooks_dir.display());
    println!("hook_path = {}", hook_path.display());

    match fs::read_to_string(&hook_path) {
        Ok(text) => {
            let installed = text.contains(HOOK_START) && text.contains(HOOK_END);
            let executable = is_executable(&hook_path);
            println!("exists = true");
            println!("fvr_installed = {installed}");
            println!("executable = {executable}");
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            println!("exists = false");
            println!("fvr_installed = false");
            println!("executable = false");
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read hook `{}`", hook_path.display()));
        }
    }
    Ok(())
}

fn is_compatible_shell_hook(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return true;
    }
    let Some(first_line) = trimmed.lines().next() else {
        return true;
    };
    let shebang = first_line.trim();
    if !shebang.starts_with("#!") {
        return true;
    }
    matches!(
        shebang,
        "#!/bin/sh" | "#!/usr/bin/env sh" | "#!/bin/bash" | "#!/usr/bin/env bash"
    )
}

fn posix_single_quote(s: &str) -> String {
    let escaped = s.replace('\'', "'\\''");
    format!("'{escaped}'")
}

#[cfg(unix)]
fn make_executable(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut perms = fs::metadata(path)
        .with_context(|| format!("failed to stat `{}`", path.display()))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)
        .with_context(|| format!("failed to chmod 0755 `{}`", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        HOOK_END, HOOK_START, RemoveOutcome, UpsertOutcome, remove_hook_block, render_hook_block,
        upsert_hook_content,
    };
    use crate::cli::FailThreshold;

    #[test]
    fn renders_hook_block_with_bypass_and_flags() {
        let block = render_hook_block(Path::new("/opt/bin/fvr's"), FailThreshold::Warning, true);
        assert!(block.starts_with(HOOK_START));
        assert!(block.ends_with(HOOK_END));
        assert!(block.contains("FVR_SKIP:-0"));
        assert!(block.contains("'/opt/bin/fvr'\\''s'"));
        assert!(block.contains("--staged --fail-on warning --interactive"));
    }

    #[test]
    fn upserts_creates_appends_updates_and_guards_non_shell_hooks() {
        let block = render_hook_block(Path::new("/usr/local/bin/fvr"), FailThreshold::Error, false);

        let created = upsert_hook_content(None, &block, false).expect("create");
        let UpsertOutcome::Created(created_text) = created else {
            panic!("expected Created");
        };
        assert!(created_text.starts_with("#!/bin/sh\n"));
        assert!(created_text.contains(HOOK_START));

        let updated = upsert_hook_content(Some(&created_text), &block, false).expect("update");
        let UpsertOutcome::Updated(updated_text) = updated else {
            panic!("expected Updated");
        };
        assert_eq!(updated_text.matches(HOOK_START).count(), 1);

        let existing_sh = "#!/bin/sh\necho custom check\n";
        let appended = upsert_hook_content(Some(existing_sh), &block, false).expect("append");
        let UpsertOutcome::Appended(appended_text) = appended else {
            panic!("expected Appended");
        };
        assert!(appended_text.contains("echo custom check"));
        assert!(appended_text.contains(HOOK_START));

        let python_hook = "#!/usr/bin/env python3\nprint('hi')\n";
        assert!(upsert_hook_content(Some(python_hook), &block, false).is_err());

        let replaced = upsert_hook_content(Some(python_hook), &block, true).expect("force replace");
        assert!(matches!(replaced, UpsertOutcome::ReplacedWithBackup(_)));
    }

    #[test]
    fn removes_fvr_block_cleanly_with_or_without_existing_checks() {
        let block = render_hook_block(Path::new("/usr/local/bin/fvr"), FailThreshold::Error, false);

        let fvr_only = format!("#!/bin/sh\nset -e\n\n{block}\n");
        assert_eq!(remove_hook_block(&fvr_only), RemoveOutcome::DeleteFile);

        let combined = format!("#!/bin/sh\necho keep-me\n\n{block}\n");
        let RemoveOutcome::KeepContent(remaining) = remove_hook_block(&combined) else {
            panic!("expected KeepContent");
        };
        assert!(remaining.contains("echo keep-me"));
        assert!(!remaining.contains(HOOK_START));
        assert!(!remaining.contains(HOOK_END));

        assert_eq!(
            remove_hook_block("#!/bin/sh\necho unrelated\n"),
            RemoveOutcome::NotInstalled
        );
    }
}
