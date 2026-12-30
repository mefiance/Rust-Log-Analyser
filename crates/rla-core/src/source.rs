use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    Auto,
    Docker,
    K3s,
    Os,
    Git,
    Terraform,
    Helm,
    Generic,
}

impl LogSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Docker => "docker",
            Self::K3s => "k3s",
            Self::Os => "os",
            Self::Git => "git",
            Self::Terraform => "terraform",
            Self::Helm => "helm",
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
            "helm" | "helmfile" | "chart" => Ok(Self::Helm),
            "generic" => Ok(Self::Generic),
            other => Err(format!(
                "unknown log source '{other}'; expected auto, docker, k3s, os, git, terraform, helm, or generic"
            )),
        }
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Broken,
}

impl HealthStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "OK",
            Self::Degraded => "DEGRADED",
            Self::Broken => "BROKEN",
        }
    }
}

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
        assert_eq!("helm".parse::<LogSource>(), Ok(LogSource::Helm));
        assert_eq!("helmfile".parse::<LogSource>(), Ok(LogSource::Helm));
        assert_eq!("chart".parse::<LogSource>(), Ok(LogSource::Helm));
        assert!("unknown".parse::<LogSource>().is_err());
    }
}
