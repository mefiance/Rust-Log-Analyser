use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Supported DevOps log domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    /// Automatically infer source from command, path, or log content.
    Auto,
    /// Docker Engine and Docker Compose logs.
    Docker,
    /// k3s, Kubernetes, containerd, and kubectl logs.
    K3s,
    /// Linux / Ubuntu OS logs (syslog, journald, dmesg, apt, dpkg, systemd).
    Os,
    /// Git commit logs and operational Git CLI output.
    Git,
    /// Terraform, OpenTofu, and Terragrunt CLI/JSON logs.
    Terraform,
    /// Fallback parser when no specific domain signature is detected.
    Generic,
}

impl LogSource {
    /// Returns the lowercase canonical name for display and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Docker => "docker",
            Self::K3s => "k3s",
            Self::Os => "os",
            Self::Git => "git",
            Self::Terraform => "terraform",
            Self::Generic => "generic",
        }
    }
}

impl fmt::Display for LogSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "docker" | "compose" => Ok(Self::Docker),
            "k3s" | "k8s" | "kubernetes" => Ok(Self::K3s),
            "os" | "linux" | "ubuntu" | "systemd" | "syslog" => Ok(Self::Os),
            "git" => Ok(Self::Git),
            "terraform" | "tf" | "tofu" | "opentofu" | "terragrunt" => Ok(Self::Terraform),
            "generic" => Ok(Self::Generic),
            other => Err(format!(
                "unknown log source '{other}'; expected auto, docker, k3s, os, git, terraform, or generic"
            )),
        }
    }
}

/// Ordered severity levels from lowest (`Debug`) to highest (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    /// Returns an uppercase label for terminal rendering.
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::Error => "ERROR",
            Self::Warning => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

/// Overall system health inferred from the analyzed log stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Broken,
}

impl HealthStatus {
    /// Returns a concise status badge for terminal output.
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "OK",
            Self::Degraded => "DEGRADED",
            Self::Broken => "BROKEN",
        }
    }
}

/// Zero-copy view of a parsed log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedLine<'a> {
    pub timestamp: Option<&'a str>,
    pub component: Option<&'a str>,
    pub severity: Severity,
    pub message: &'a str,
    pub raw: &'a str,
}

#[cfg(test)]
mod tests {
    use super::{LogSource, Severity};

    #[test]
    fn severity_ordering_places_critical_highest() {
        assert!(Severity::Critical > Severity::Error);
        assert!(Severity::Error > Severity::Warning);
        assert!(Severity::Warning > Severity::Info);
        assert!(Severity::Info > Severity::Debug);
    }

    #[test]
    fn log_source_parses_aliases() {
        assert_eq!("k8s".parse::<LogSource>(), Ok(LogSource::K3s));
        assert_eq!("ubuntu".parse::<LogSource>(), Ok(LogSource::Os));
        assert_eq!("compose".parse::<LogSource>(), Ok(LogSource::Docker));
        assert_eq!("git".parse::<LogSource>(), Ok(LogSource::Git));
        assert_eq!("terraform".parse::<LogSource>(), Ok(LogSource::Terraform));
        assert_eq!("tf".parse::<LogSource>(), Ok(LogSource::Terraform));
        assert_eq!("tofu".parse::<LogSource>(), Ok(LogSource::Terraform));
        assert_eq!("opentofu".parse::<LogSource>(), Ok(LogSource::Terraform));
        assert_eq!("terragrunt".parse::<LogSource>(), Ok(LogSource::Terraform));
        assert!("unknown".parse::<LogSource>().is_err());
    }
}
