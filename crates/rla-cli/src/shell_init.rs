use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use anyhow::Context;

use crate::config::{AutomationMode, DEFAULT_AUTO_WRAP, RlaConfig, config_path};

const RC_MARKER: &str = "# rla shell automation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
    PowerShell,
}

impl ShellKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zsh => "zsh",
            Self::Bash => "bash",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
        }
    }

    pub fn eval_line(self) -> &'static str {
        match self {
            Self::Zsh => "eval \"$(rla init zsh)\"  # rla shell automation",
            Self::Bash => "eval \"$(rla init bash)\"  # rla shell automation",
            Self::Fish => "rla init fish | source  # rla shell automation",
            Self::PowerShell => {
                "Invoke-Expression (& rla init powershell | Out-String)  # rla shell automation"
            }
        }
    }

    pub fn profile_path(self) -> Option<PathBuf> {
        if cfg!(windows) {
            if self == Self::PowerShell {
                let docs = std::env::var_os("USERPROFILE").map(PathBuf::from)?;
                return Some(
                    docs.join("Documents")
                        .join("PowerShell")
                        .join("Microsoft.PowerShell_profile.ps1"),
                );
            }
            return None;
        }
        let home = PathBuf::from(std::env::var_os("HOME")?);
        match self {
            Self::Zsh => Some(home.join(".zshrc")),
            Self::Bash => Some(home.join(".bashrc")),
            Self::Fish => Some(home.join(".config").join("fish").join("config.fish")),
            Self::PowerShell => None,
        }
    }
}

impl FromStr for ShellKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "zsh" => Ok(Self::Zsh),
            "bash" => Ok(Self::Bash),
            "fish" => Ok(Self::Fish),
            "powershell" | "pwsh" | "ps1" => Ok(Self::PowerShell),
            other => Err(format!(
                "unsupported shell '{other}'; expected zsh, bash, fish, or powershell"
            )),
        }
    }
}

pub fn detect_current_shell() -> Option<ShellKind> {
    if let Some(shell) = std::env::var_os("SHELL") {
        let lower = shell.to_string_lossy().to_ascii_lowercase();
        if lower.contains("zsh") {
            return Some(ShellKind::Zsh);
        }
        if lower.contains("fish") {
            return Some(ShellKind::Fish);
        }
        if lower.contains("bash") {
            return Some(ShellKind::Bash);
        }
        if lower.contains("pwsh") || lower.contains("powershell") {
            return Some(ShellKind::PowerShell);
        }
    }
    if cfg!(windows) {
        return Some(ShellKind::PowerShell);
    }
    None
}

pub fn run_init(args: &[String], cfg: &RlaConfig) -> anyhow::Result<ExitCode> {
    let mut shell: Option<ShellKind> = None;
    let mut force_all = false;

    for arg in args {
        match arg.as_str() {
            "--all" => force_all = true,
            "-h" | "--help" => {
                println!("Usage: rla init <zsh|bash|fish|powershell> [--all]");
                println!("Prints opt-in shell wrapper functions for eval/source.");
                return Ok(ExitCode::SUCCESS);
            }
            other => {
                if shell.is_none() {
                    shell = Some(other.parse::<ShellKind>().map_err(anyhow::Error::msg)?);
                } else {
                    return Err(anyhow::anyhow!(
                        "unexpected argument `{other}` for rla init"
                    ));
                }
            }
        }
    }

    let target_shell = shell
        .or_else(detect_current_shell)
        .ok_or_else(|| anyhow::anyhow!("specify a shell: rla init <zsh|bash|fish|powershell>"))?;

    let tools: Vec<String> = if force_all {
        DEFAULT_AUTO_WRAP.iter().map(|s| (*s).to_owned()).collect()
    } else {
        cfg.effective_wrap_tools().to_vec()
    };

    print!("{}", generate_init_script(target_shell, &tools));
    Ok(ExitCode::SUCCESS)
}

pub fn run_config(cfg: &RlaConfig) -> anyhow::Result<ExitCode> {
    let path = config_path();
    println!("Config path: {}", path.display());
    println!(
        "Status:      {}",
        if path.exists() {
            "loaded"
        } else {
            "default (not created yet)"
        }
    );
    println!();
    print!("{}", cfg.to_toml());
    Ok(ExitCode::SUCCESS)
}

pub fn run_setup(args: &[String]) -> anyhow::Result<ExitCode> {
    let uninstall = args.iter().any(|a| a == "--uninstall");
    let cfg_path = config_path();

    if uninstall {
        let mut cfg = RlaConfig::load_from(&cfg_path);
        cfg.mode = AutomationMode::Manual;
        cfg.auto_wrap.clear();
        cfg.save(&cfg_path)?;

        let mut removed_from = None;
        if let Some(shell) = detect_current_shell()
            && let Some(rc_path) = shell.profile_path()
            && remove_rc_line(&rc_path)?
        {
            removed_from = Some(rc_path);
        }

        println!("Switched rla to manual mode in {}", cfg_path.display());
        if let Some(rc_path) = removed_from {
            println!("Removed shell automation hook from {}", rc_path.display());
        }
        return Ok(ExitCode::SUCCESS);
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        println!(
            "rla setup is interactive. Current config: {}",
            cfg_path.display()
        );
        println!("To stay manual, run: rla <command>");
        println!("To enable opt-in shell wrappers, run: eval \"$(rla init zsh --all)\"");
        return Ok(ExitCode::SUCCESS);
    }

    println!("rla automation setup");
    println!("Choose how you prefer to use rla:");
    println!(
        "  [1] Manual (recommended default) — type `rla <command>` yourself; no shell changes"
    );
    println!(
        "  [2] Opt-in automation — auto-wrap docker/kubectl/helm/terraform logs in interactive TTYs"
    );
    println!(
        "      (bypass anytime with `RLA_BYPASS=1`; pipes and `-f`/`--follow` stay untouched)"
    );

    let mut stdin = BufReader::new(io::stdin().lock());
    let choice = prompt_line(&mut stdin, "\nEnter choice [1/2] (default 1): ")?;
    if choice.trim() != "2" {
        let mut cfg = RlaConfig::load_from(&cfg_path);
        cfg.mode = AutomationMode::Manual;
        cfg.auto_wrap.clear();
        cfg.save(&cfg_path)?;
        println!(
            "Saved manual mode to {}. Your shell profile was not modified.",
            cfg_path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let default_tools = DEFAULT_AUTO_WRAP.join(",");
    let tools_input = prompt_line(
        &mut stdin,
        &format!("Tools to auto-wrap [{default_tools}]: "),
    )?;
    let auto_wrap = parse_selected_tools(&tools_input);

    let detected = detect_current_shell();
    let shell_prompt = match detected {
        Some(s) => format!("Shell (zsh/bash/fish/powershell) [{}]: ", s.as_str()),
        None => "Shell (zsh/bash/fish/powershell) [zsh]: ".to_owned(),
    };
    let shell_input = prompt_line(&mut stdin, &shell_prompt)?;
    let shell = if shell_input.trim().is_empty() {
        detected.unwrap_or(ShellKind::Zsh)
    } else {
        shell_input
            .parse::<ShellKind>()
            .map_err(anyhow::Error::msg)?
    };

    let mut cfg = RlaConfig::load_from(&cfg_path);
    cfg.mode = AutomationMode::Auto;
    cfg.auto_wrap = auto_wrap;
    cfg.save(&cfg_path)?;
    println!("\nSaved config to {}", cfg_path.display());

    let eval_line = shell.eval_line();
    if let Some(rc_path) = shell.profile_path() {
        let answer = prompt_line(
            &mut stdin,
            &format!("Append `{eval_line}` to {}? [y/N]: ", rc_path.display()),
        )?;
        if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            let added = append_rc_line(&rc_path, eval_line)?;
            if added {
                println!("Added rla automation line to {}", rc_path.display());
            } else {
                println!(
                    "rla automation line is already present in {}",
                    rc_path.display()
                );
            }
            println!("Restart your shell (or source your profile) to activate.");
        } else {
            println!(
                "Skipped modifying {}. To enable later, add:",
                rc_path.display()
            );
            println!("  {eval_line}");
        }
    } else {
        println!("Add this line to your shell profile to activate:");
        println!("  {eval_line}");
    }

    Ok(ExitCode::SUCCESS)
}

pub fn generate_init_script(shell: ShellKind, tools: &[String]) -> String {
    if tools.is_empty() {
        return format!(
            "# rla is configured in manual mode (no shell wrappers enabled).\n# Run `rla setup` to enable opt-in automation, or pass `--all` to preview.\n# shell: {}\n",
            shell.as_str()
        );
    }

    let mut out = String::new();
    out.push_str(&format!(
        "# Generated by `rla init {}`. Set RLA_BYPASS=1 to bypass.\n",
        shell.as_str()
    ));

    let has = |name: &str| tools.iter().any(|t| t.eq_ignore_ascii_case(name));

    match shell {
        ShellKind::Zsh | ShellKind::Bash => {
            if has("docker") {
                out.push_str(POSIX_DOCKER_FN);
            }
            if has("kubectl") {
                out.push_str(POSIX_KUBECTL_FN);
            }
            if has("helm") {
                out.push_str(POSIX_HELM_FN);
            }
            if has("terraform") {
                out.push_str(POSIX_TERRAFORM_FN);
            }
        }
        ShellKind::Fish => {
            if has("docker") {
                out.push_str(FISH_DOCKER_FN);
            }
            if has("kubectl") {
                out.push_str(FISH_KUBECTL_FN);
            }
            if has("helm") {
                out.push_str(FISH_HELM_FN);
            }
            if has("terraform") {
                out.push_str(FISH_TERRAFORM_FN);
            }
        }
        ShellKind::PowerShell => {
            if has("docker") {
                out.push_str(PS_DOCKER_FN);
            }
            if has("kubectl") {
                out.push_str(PS_KUBECTL_FN);
            }
            if has("helm") {
                out.push_str(PS_HELM_FN);
            }
            if has("terraform") {
                out.push_str(PS_TERRAFORM_FN);
            }
        }
    }

    out
}

fn parse_selected_tools(input: &str) -> Vec<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return DEFAULT_AUTO_WRAP.iter().map(|s| (*s).to_owned()).collect();
    }
    let allowed = ["docker", "kubectl", "helm", "terraform"];
    let mut selected = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim().to_ascii_lowercase();
        if allowed.contains(&item.as_str()) && !selected.contains(&item) {
            selected.push(item);
        }
    }
    if selected.is_empty() {
        DEFAULT_AUTO_WRAP.iter().map(|s| (*s).to_owned()).collect()
    } else {
        selected
    }
}

fn prompt_line<R: BufRead>(reader: &mut R, prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    reader.read_line(&mut buf)?;
    Ok(buf)
}

pub fn append_rc_line(rc_path: &Path, line: &str) -> anyhow::Result<bool> {
    let existing = fs::read_to_string(rc_path).unwrap_or_default();
    if existing.lines().any(|l| l.contains(RC_MARKER)) {
        return Ok(false);
    }
    if let Some(parent) = rc_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(line);
    updated.push('\n');
    fs::write(rc_path, updated)
        .with_context(|| format!("failed to update `{}`", rc_path.display()))?;
    Ok(true)
}

pub fn remove_rc_line(rc_path: &Path) -> anyhow::Result<bool> {
    let Ok(existing) = fs::read_to_string(rc_path) else {
        return Ok(false);
    };
    let mut removed = false;
    let mut kept = Vec::new();
    for line in existing.lines() {
        if line.contains(RC_MARKER) {
            removed = true;
        } else {
            kept.push(line);
        }
    }
    if !removed {
        return Ok(false);
    }
    let mut updated = kept.join("\n");
    if !updated.is_empty() {
        updated.push('\n');
    }
    fs::write(rc_path, updated)
        .with_context(|| format!("failed to update `{}`", rc_path.display()))?;
    Ok(true)
}

const POSIX_DOCKER_FN: &str = r#"
docker() {
    if [ -n "${RLA_BYPASS:-}" ] || [ ! -t 1 ]; then
        command docker "$@"
        return
    fi
    case "$*" in
        *-f*|*--follow*) command docker "$@"; return ;;
    esac
    if [ "${1:-}" = "logs" ] || { [ "${1:-}" = "compose" ] && [ "${2:-}" = "logs" ]; }; then
        rla docker "$@"
    else
        command docker "$@"
    fi
}
"#;

const POSIX_KUBECTL_FN: &str = r#"
kubectl() {
    if [ -n "${RLA_BYPASS:-}" ] || [ ! -t 1 ]; then
        command kubectl "$@"
        return
    fi
    case "$*" in
        *-f*|*--follow*) command kubectl "$@"; return ;;
    esac
    if [ "${1:-}" = "logs" ]; then
        rla kubectl "$@"
    else
        command kubectl "$@"
    fi
}
"#;

const POSIX_HELM_FN: &str = r#"
helm() {
    if [ -n "${RLA_BYPASS:-}" ] || [ ! -t 1 ]; then
        command helm "$@"
        return
    fi
    case "${1:-}" in
        install|upgrade|rollback|lint) rla helm "$@" ;;
        *) command helm "$@" ;;
    esac
}
"#;

const POSIX_TERRAFORM_FN: &str = r#"
terraform() {
    if [ -n "${RLA_BYPASS:-}" ] || [ ! -t 1 ]; then
        command terraform "$@"
        return
    fi
    case "${1:-}" in
        plan|validate|init) rla terraform "$@" ;;
        apply)
            case "$*" in
                *-auto-approve*|*-json*) rla terraform "$@" ;;
                *) command terraform "$@" ;;
            esac
            ;;
        *) command terraform "$@" ;;
    esac
}
"#;

const FISH_DOCKER_FN: &str = r#"
function docker
    if set -q RLA_BYPASS; or not isatty stdout
        command docker $argv
        return
    end
    if contains -- -f $argv; or contains -- --follow $argv
        command docker $argv
        return
    end
    if test (count $argv) -ge 1 -a "$argv[1]" = "logs"; or test (count $argv) -ge 2 -a "$argv[1]" = "compose" -a "$argv[2]" = "logs"
        rla docker $argv
    else
        command docker $argv
    end
end
"#;

const FISH_KUBECTL_FN: &str = r#"
function kubectl
    if set -q RLA_BYPASS; or not isatty stdout
        command kubectl $argv
        return
    end
    if contains -- -f $argv; or contains -- --follow $argv
        command kubectl $argv
        return
    end
    if test (count $argv) -ge 1 -a "$argv[1]" = "logs"
        rla kubectl $argv
    else
        command kubectl $argv
    end
end
"#;

const FISH_HELM_FN: &str = r#"
function helm
    if set -q RLA_BYPASS; or not isatty stdout
        command helm $argv
        return
    end
    if test (count $argv) -ge 1; and contains -- "$argv[1]" install upgrade rollback lint
        rla helm $argv
    else
        command helm $argv
    end
end
"#;

const FISH_TERRAFORM_FN: &str = r#"
function terraform
    if set -q RLA_BYPASS; or not isatty stdout
        command terraform $argv
        return
    end
    if test (count $argv) -ge 1; and contains -- "$argv[1]" plan validate init
        rla terraform $argv
    else if test (count $argv) -ge 1 -a "$argv[1]" = "apply"; and begin; contains -- -auto-approve $argv; or contains -- -json $argv; end
        rla terraform $argv
    else
        command terraform $argv
    end
end
"#;

const PS_DOCKER_FN: &str = r#"
function docker {
    $real = (Get-Command -Name docker -CommandType Application | Select-Object -First 1).Source
    if ($env:RLA_BYPASS -or [Console]::IsOutputRedirected -or ($args -contains '-f') -or ($args -contains '--follow')) {
        & $real @args
        return
    }
    if (($args.Count -ge 1 -and $args[0] -eq 'logs') -or ($args.Count -ge 2 -and $args[0] -eq 'compose' -and $args[1] -eq 'logs')) {
        & rla docker @args
    } else {
        & $real @args
    }
}
"#;

const PS_KUBECTL_FN: &str = r#"
function kubectl {
    $real = (Get-Command -Name kubectl -CommandType Application | Select-Object -First 1).Source
    if ($env:RLA_BYPASS -or [Console]::IsOutputRedirected -or ($args -contains '-f') -or ($args -contains '--follow')) {
        & $real @args
        return
    }
    if ($args.Count -ge 1 -and $args[0] -eq 'logs') {
        & rla kubectl @args
    } else {
        & $real @args
    }
}
"#;

const PS_HELM_FN: &str = r#"
function helm {
    $real = (Get-Command -Name helm -CommandType Application | Select-Object -First 1).Source
    if ($env:RLA_BYPASS -or [Console]::IsOutputRedirected) {
        & $real @args
        return
    }
    if ($args.Count -ge 1 -and @('install', 'upgrade', 'rollback', 'lint') -contains $args[0]) {
        & rla helm @args
    } else {
        & $real @args
    }
}
"#;

const PS_TERRAFORM_FN: &str = r#"
function terraform {
    $real = (Get-Command -Name terraform -CommandType Application | Select-Object -First 1).Source
    if ($env:RLA_BYPASS -or [Console]::IsOutputRedirected) {
        & $real @args
        return
    }
    if ($args.Count -ge 1 -and @('plan', 'validate', 'init') -contains $args[0]) {
        & rla terraform @args
    } elseif ($args.Count -ge 1 -and $args[0] -eq 'apply' -and (($args -contains '-auto-approve') -or ($args -contains '-json'))) {
        & rla terraform @args
    } else {
        & $real @args
    }
}
"#;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{ShellKind, append_rc_line, generate_init_script, remove_rc_line};

    #[test]
    fn generates_guarded_scripts_for_all_shells() {
        let tools = vec![
            "docker".to_owned(),
            "kubectl".to_owned(),
            "helm".to_owned(),
            "terraform".to_owned(),
        ];

        let zsh = generate_init_script(ShellKind::Zsh, &tools);
        assert!(zsh.contains("RLA_BYPASS"));
        assert!(zsh.contains("[ ! -t 1 ]"));
        assert!(zsh.contains("--follow"));
        assert!(zsh.contains("rla helm"));
        assert!(zsh.contains("rla terraform"));

        let fish = generate_init_script(ShellKind::Fish, &tools);
        assert!(fish.contains("isatty stdout"));
        assert!(fish.contains("function kubectl"));

        let ps = generate_init_script(ShellKind::PowerShell, &tools);
        assert!(ps.contains("IsOutputRedirected"));
        assert!(ps.contains("Get-Command -Name docker"));

        let manual = generate_init_script(ShellKind::Bash, &[]);
        assert!(manual.contains("manual mode"));
    }

    #[test]
    fn rc_line_append_is_idempotent_and_removable() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rla-rc-test-{stamp}"));
        let rc = dir.join(".zshrc");
        fs::create_dir_all(&dir).expect("create temp dir");
        fs::write(&rc, "export EDITOR=vim\n").expect("seed rc");

        let line = ShellKind::Zsh.eval_line();
        assert!(append_rc_line(&rc, line).expect("append once"));
        assert!(!append_rc_line(&rc, line).expect("skip duplicate"));

        let content = fs::read_to_string(&rc).expect("read rc");
        assert!(content.contains("export EDITOR=vim"));
        assert_eq!(content.matches("# rla shell automation").count(), 1);

        assert!(remove_rc_line(&rc).expect("remove line"));
        assert!(!remove_rc_line(&rc).expect("remove again returns false"));
        let after = fs::read_to_string(&rc).expect("read cleaned rc");
        assert_eq!(after, "export EDITOR=vim\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
