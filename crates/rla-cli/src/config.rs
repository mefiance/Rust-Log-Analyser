use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;

pub const DEFAULT_AUTO_WRAP: &[&str] = &["docker", "kubectl", "helm", "terraform"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutomationMode {
    #[default]
    Manual,
    Auto,
}

impl AutomationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "manual" => Some(Self::Manual),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RlaConfig {
    pub mode: AutomationMode,
    pub no_color: bool,
    pub no_prompt: bool,
    pub max_events: Option<usize>,
    pub threads: Option<usize>,
    pub auto_wrap: Vec<String>,
}

impl RlaConfig {
    pub fn load() -> Self {
        let path = config_path();
        Self::load_from(&path)
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(content) = fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse_toml(&content)
    }

    pub fn parse_toml(content: &str) -> Self {
        let mut cfg = Self::default();
        let mut saw_auto_wrap = false;

        for raw_line in content.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();

            match key {
                "mode" => {
                    if let Some(parsed) = parse_string(val).and_then(|s| AutomationMode::parse(&s))
                    {
                        cfg.mode = parsed;
                    }
                }
                "no_color" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.no_color = b;
                    }
                }
                "no_prompt" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.no_prompt = b;
                    }
                }
                "max_events" => {
                    if let Ok(n) = val.parse::<usize>() {
                        cfg.max_events = Some(n);
                    }
                }
                "threads" => {
                    if let Ok(n) = val.parse::<usize>()
                        && n > 0
                    {
                        cfg.threads = Some(n);
                    }
                }
                "auto_wrap" => {
                    if let Some(items) = parse_string_array(val) {
                        cfg.auto_wrap = items;
                        saw_auto_wrap = true;
                    }
                }
                _ => {}
            }
        }

        if cfg.mode == AutomationMode::Auto && !saw_auto_wrap {
            cfg.auto_wrap = DEFAULT_AUTO_WRAP.iter().map(|s| (*s).to_owned()).collect();
        }
        cfg
    }

    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("mode = \"{}\"\n", self.mode.as_str()));
        out.push_str(&format!("no_color = {}\n", self.no_color));
        out.push_str(&format!("no_prompt = {}\n", self.no_prompt));
        if let Some(max_events) = self.max_events {
            out.push_str(&format!("max_events = {max_events}\n"));
        }
        if let Some(threads) = self.threads {
            out.push_str(&format!("threads = {threads}\n"));
        }
        let quoted: Vec<String> = self.auto_wrap.iter().map(|t| format!("\"{t}\"")).collect();
        out.push_str(&format!("auto_wrap = [{}]\n", quoted.join(", ")));
        out
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create config directory `{}`", parent.display())
            })?;
        }
        fs::write(path, self.to_toml())
            .with_context(|| format!("failed to write config file `{}`", path.display()))?;
        Ok(())
    }

    pub fn effective_wrap_tools(&self) -> &[String] {
        match self.mode {
            AutomationMode::Auto => self.auto_wrap.as_slice(),
            AutomationMode::Manual => &[],
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Some(custom) = std::env::var_os("RLA_CONFIG_PATH")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA")
            && !appdata.is_empty()
        {
            return PathBuf::from(appdata).join("rla").join("config.toml");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return PathBuf::from(profile)
                .join(".config")
                .join("rla")
                .join("config.toml");
        }
        return PathBuf::from("rla.toml");
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("rla").join("config.toml");
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".config")
            .join("rla")
            .join("config.toml");
    }
    PathBuf::from(".rla.toml")
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut quote_char = b'"';
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if in_quotes {
            if b == quote_char {
                in_quotes = false;
            }
        } else if b == b'"' || b == b'\'' {
            in_quotes = true;
            quote_char = b;
        } else if b == b'#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return Some(trimmed[1..trimmed.len() - 1].to_owned());
    }
    None
}

fn parse_string_array(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let mut items = Vec::new();
    for part in inner.split(',') {
        let seg = part.trim();
        if seg.is_empty() {
            continue;
        }
        items.push(parse_string(seg)?);
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{AutomationMode, DEFAULT_AUTO_WRAP, RlaConfig};

    #[test]
    fn parses_comments_booleans_numbers_and_arrays() {
        let raw = r#"
# rla user config
mode = "auto" # enable shell wrappers
no_color = true
no_prompt = true
max_events = 8
threads = 4
auto_wrap = ["docker", "helm"]
"#;
        let cfg = RlaConfig::parse_toml(raw);
        assert_eq!(cfg.mode, AutomationMode::Auto);
        assert!(cfg.no_color);
        assert!(cfg.no_prompt);
        assert_eq!(cfg.max_events, Some(8));
        assert_eq!(cfg.threads, Some(4));
        assert_eq!(cfg.auto_wrap, vec!["docker", "helm"]);
        assert_eq!(cfg.effective_wrap_tools(), &["docker", "helm"]);
    }

    #[test]
    fn auto_mode_without_auto_wrap_uses_defaults() {
        let cfg = RlaConfig::parse_toml("mode = \"auto\"\n");
        let expected: Vec<String> = DEFAULT_AUTO_WRAP.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(cfg.effective_wrap_tools(), expected.as_slice());
    }

    #[test]
    fn round_trips_save_and_load_and_missing_returns_default() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rla-config-test-{stamp}"));
        let path = dir.join("config.toml");

        assert_eq!(RlaConfig::load_from(&path), RlaConfig::default());

        let original = RlaConfig {
            mode: AutomationMode::Auto,
            no_color: false,
            no_prompt: true,
            max_events: Some(12),
            threads: Some(2),
            auto_wrap: vec!["docker".to_owned(), "kubectl".to_owned()],
        };
        original.save(&path).expect("save config");
        let loaded = RlaConfig::load_from(&path);
        assert_eq!(loaded, original);

        let _ = fs::remove_dir_all(&dir);
    }
}
