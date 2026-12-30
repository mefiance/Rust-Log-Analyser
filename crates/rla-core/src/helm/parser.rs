use crate::rules::{contains_ascii_ignore_case, infer_severity_from_text};
use crate::source::{ParsedLine, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHelmLine<'a> {
    pub parsed: ParsedLine<'a>,
    pub kind: HelmLineKind<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelmLineKind<'a> {
    None,
    ReleaseField {
        field: ReleaseFieldKind,
        value: &'a str,
    },
    ReleaseMessage {
        release: &'a str,
        op: HelmOp,
        rolled_back: bool,
        atomic: bool,
    },
    DebugResourceDelta {
        delta: ResourceDelta,
    },
    DebugWaitTimeout {
        timeout: &'a str,
    },
    DebugChartVersion {
        version: &'a str,
    },
    HookEvent {
        phase: &'a str,
        target: &'a str,
        failed: bool,
    },
    LintSummary {
        linted: usize,
        failed: usize,
    },
    FailedTemplate {
        path: &'a str,
    },
    HelmfileRelease {
        op: HelmOp,
        release: &'a str,
        chart: Option<&'a str>,
        namespace: Option<&'a str>,
    },
    OperationHint(HelmOp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseFieldKind {
    Name,
    Namespace,
    Status,
    Revision,
    Chart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelmOp {
    Dependency,
    Pull,
    Lint,
    Template,
    Diff,
    Sync,
    Install,
    Upgrade,
    Uninstall,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceDelta {
    Created(usize),
    Updated(usize),
    Deleted(usize),
}

pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    parse_line_detailed(raw).parsed
}

pub fn parse_line_detailed(raw: &str) -> ParsedHelmLine<'_> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "---" {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::None,
        };
    }

    if let Some(detailed) = parse_debug_line(raw, trimmed) {
        return detailed;
    }

    if let Some(detailed) = parse_lint_line(raw, trimmed) {
        return detailed;
    }

    if let Some(rest) = trimmed.strip_prefix("Error:") {
        let msg = rest.trim_start();
        let kind = classify_error_message(msg);
        let component = match kind {
            HelmLineKind::FailedTemplate { path } => Some(path),
            HelmLineKind::ReleaseMessage { release, .. } => Some(release),
            _ => None,
        };
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component,
                severity: Severity::Error,
                message: msg,
                raw,
            },
            kind,
        };
    }

    if let Some(rest) = trimmed.strip_prefix("WARNING:") {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Warning,
                message: rest.trim_start(),
                raw,
            },
            kind: HelmLineKind::None,
        };
    }

    if let Some((field, value)) = parse_release_field(trimmed) {
        let sev = if field == ReleaseFieldKind::Status
            && (value.eq_ignore_ascii_case("failed") || value.starts_with("pending-"))
        {
            Severity::Error
        } else {
            Severity::Info
        };
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: (field == ReleaseFieldKind::Name).then_some(value),
                severity: sev,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::ReleaseField { field, value },
        };
    }

    if let Some(detailed) = parse_helmfile_line(raw, trimmed) {
        return detailed;
    }

    if let Some(kind) = parse_release_action_line(trimmed) {
        let component = match kind {
            HelmLineKind::ReleaseMessage { release, .. } => Some(release),
            _ => None,
        };
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind,
        };
    }

    if let Some((linted, failed)) = parse_lint_summary(trimmed) {
        let severity = if failed > 0 {
            Severity::Error
        } else {
            Severity::Info
        };
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::LintSummary { linted, failed },
        };
    }

    if trimmed.starts_with("Rollback was a success") {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::OperationHint(HelmOp::Rollback),
        };
    }

    if trimmed.starts_with("Hang tight while we grab the latest")
        || (trimmed.starts_with("Saving ") && trimmed.contains(" chart"))
    {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::OperationHint(HelmOp::Dependency),
        };
    }

    if trimmed.starts_with("Pulled: ") || trimmed.starts_with("Digest: sha256:") {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::OperationHint(HelmOp::Pull),
        };
    }

    if trimmed.starts_with("# Source: ") {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::OperationHint(HelmOp::Template),
        };
    }

    if let Some(path) = extract_template_path(trimmed) {
        return ParsedHelmLine {
            parsed: ParsedLine {
                timestamp: None,
                component: Some(path),
                severity: infer_severity_from_text(trimmed),
                message: trimmed,
                raw,
            },
            kind: HelmLineKind::FailedTemplate { path },
        };
    }

    ParsedHelmLine {
        parsed: ParsedLine {
            timestamp: None,
            component: None,
            severity: infer_severity_from_text(trimmed),
            message: trimmed,
            raw,
        },
        kind: HelmLineKind::None,
    }
}

fn parse_debug_line<'a>(raw: &'a str, trimmed: &'a str) -> Option<ParsedHelmLine<'a>> {
    let idx = trimmed.find(": [debug] ")?;
    let comp = trimmed[..idx].trim();
    if comp.is_empty() || comp.contains(' ') {
        return None;
    }
    let msg = trimmed[idx + 10..].trim();

    let kind = if let Some(rest) = msg.strip_prefix("Original chart version: ") {
        let ver = rest.trim_matches('"').trim();
        if !ver.is_empty() {
            HelmLineKind::DebugChartVersion { version: ver }
        } else {
            HelmLineKind::None
        }
    } else if let Some(n) = parse_resource_count(msg, "creating ") {
        HelmLineKind::DebugResourceDelta {
            delta: ResourceDelta::Created(n),
        }
    } else if let Some(n) = parse_resource_count(msg, "deleting ") {
        HelmLineKind::DebugResourceDelta {
            delta: ResourceDelta::Deleted(n),
        }
    } else if msg.starts_with("Patch ") {
        HelmLineKind::DebugResourceDelta {
            delta: ResourceDelta::Updated(1),
        }
    } else if let Some(timeout_idx) = msg.find("with timeout of ") {
        let timeout = msg[timeout_idx + 16..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('.');
        if !timeout.is_empty() {
            HelmLineKind::DebugWaitTimeout { timeout }
        } else {
            HelmLineKind::None
        }
    } else if let Some((phase, target)) = parse_debug_hook_exec(msg) {
        HelmLineKind::HookEvent {
            phase,
            target,
            failed: false,
        }
    } else {
        HelmLineKind::None
    };

    Some(ParsedHelmLine {
        parsed: ParsedLine {
            timestamp: None,
            component: Some(comp),
            severity: Severity::Debug,
            message: msg,
            raw,
        },
        kind,
    })
}

fn parse_lint_line<'a>(raw: &'a str, trimmed: &'a str) -> Option<ParsedHelmLine<'a>> {
    let (severity, rest) = if let Some(r) = trimmed.strip_prefix("[ERROR] ") {
        (Severity::Error, r.trim())
    } else if let Some(r) = trimmed.strip_prefix("[WARNING] ") {
        (Severity::Warning, r.trim())
    } else if let Some(r) = trimmed.strip_prefix("[INFO] ") {
        (Severity::Info, r.trim())
    } else {
        return None;
    };

    let (component, kind) = if let Some((path, _)) = rest.split_once(':') {
        let p = path.trim();
        let is_template = p.starts_with("templates/") || p.contains("/templates/");
        if severity == Severity::Error && is_template {
            (Some(p), HelmLineKind::FailedTemplate { path: p })
        } else {
            (
                (!p.is_empty() && !p.contains(' ')).then_some(p),
                HelmLineKind::OperationHint(HelmOp::Lint),
            )
        }
    } else {
        (None, HelmLineKind::OperationHint(HelmOp::Lint))
    };

    Some(ParsedHelmLine {
        parsed: ParsedLine {
            timestamp: None,
            component,
            severity,
            message: rest,
            raw,
        },
        kind,
    })
}

fn classify_error_message(msg: &str) -> HelmLineKind<'_> {
    if let Some(path) = extract_template_path(msg) {
        return HelmLineKind::FailedTemplate { path };
    }

    if let Some((phase, target)) = extract_failed_hook(msg) {
        return HelmLineKind::HookEvent {
            phase,
            target,
            failed: true,
        };
    }

    if contains_ascii_ignore_case(
        msg.as_bytes(),
        b"has been rolled back due to atomic being set",
    ) {
        if let Some(release) = extract_release_after_word(msg, "release ") {
            return HelmLineKind::ReleaseMessage {
                release,
                op: HelmOp::Upgrade,
                rolled_back: true,
                atomic: true,
            };
        }
        return HelmLineKind::OperationHint(HelmOp::Rollback);
    }

    if msg.starts_with("UPGRADE FAILED:") {
        return HelmLineKind::OperationHint(HelmOp::Upgrade);
    }
    if msg.starts_with("INSTALLATION FAILED:") {
        return HelmLineKind::OperationHint(HelmOp::Install);
    }
    if msg.starts_with("ROLLBACK FAILED:") {
        return HelmLineKind::OperationHint(HelmOp::Rollback);
    }
    if msg.starts_with("UNINSTALL FAILED:") {
        return HelmLineKind::OperationHint(HelmOp::Uninstall);
    }

    HelmLineKind::None
}

fn parse_release_field(trimmed: &str) -> Option<(ReleaseFieldKind, &str)> {
    let (label, rest) = trimmed.split_once(':')?;
    let value = rest.trim();
    if value.is_empty() {
        return None;
    }
    match label {
        "NAME" => Some((ReleaseFieldKind::Name, value)),
        "NAMESPACE" => Some((ReleaseFieldKind::Namespace, value)),
        "STATUS" => Some((ReleaseFieldKind::Status, value)),
        "REVISION" => {
            if value.bytes().all(|b| b.is_ascii_digit()) {
                Some((ReleaseFieldKind::Revision, value))
            } else {
                None
            }
        }
        "CHART" => Some((ReleaseFieldKind::Chart, value)),
        _ => None,
    }
}

fn parse_release_action_line(trimmed: &str) -> Option<HelmLineKind<'_>> {
    if let Some(rest) = trimmed.strip_prefix("Release \"")
        && let Some((release, tail)) = rest.split_once('"')
        && !release.is_empty()
    {
        if tail.contains("has been upgraded") {
            return Some(HelmLineKind::ReleaseMessage {
                release,
                op: HelmOp::Upgrade,
                rolled_back: false,
                atomic: false,
            });
        }
        if tail.contains("does not exist. Installing it now") {
            return Some(HelmLineKind::ReleaseMessage {
                release,
                op: HelmOp::Install,
                rolled_back: false,
                atomic: false,
            });
        }
    }

    if let Some(rest) = trimmed.strip_prefix("release \"")
        && let Some((release, tail)) = rest.split_once('"')
        && !release.is_empty()
        && tail.trim().starts_with("uninstalled")
    {
        return Some(HelmLineKind::ReleaseMessage {
            release,
            op: HelmOp::Uninstall,
            rolled_back: false,
            atomic: false,
        });
    }

    None
}

fn parse_helmfile_line<'a>(raw: &'a str, trimmed: &'a str) -> Option<ParsedHelmLine<'a>> {
    let (op, rest) = if let Some(r) = trimmed.strip_prefix("Upgrading ") {
        (HelmOp::Upgrade, r)
    } else if let Some(r) = trimmed.strip_prefix("Comparing ") {
        (HelmOp::Diff, r)
    } else if let Some(r) = trimmed.strip_prefix("Syncing ") {
        (HelmOp::Sync, r)
    } else if let Some(r) = trimmed.strip_prefix("Destroying ") {
        (HelmOp::Uninstall, r)
    } else {
        return None;
    };

    let release = extract_kv_field(rest, "release=")?;
    let chart = extract_kv_field(rest, "chart=");
    let namespace = extract_kv_field(rest, "namespace=");

    Some(ParsedHelmLine {
        parsed: ParsedLine {
            timestamp: None,
            component: Some(release),
            severity: Severity::Info,
            message: trimmed,
            raw,
        },
        kind: HelmLineKind::HelmfileRelease {
            op,
            release,
            chart,
            namespace,
        },
    })
}

fn extract_kv_field<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let idx = s.find(prefix)?;
    let rest = &s[idx + prefix.len()..];
    let end = rest.find([',', ' ', '\t']).unwrap_or(rest.len());
    let val = rest[..end].trim();
    (!val.is_empty()).then_some(val)
}

fn parse_lint_summary(trimmed: &str) -> Option<(usize, usize)> {
    let (left, right) = trimmed.split_once(" chart(s) linted, ")?;
    let linted = left.trim().parse::<usize>().ok()?;
    let failed_str = right.strip_suffix(" chart(s) failed")?.trim();
    let failed = failed_str.parse::<usize>().ok()?;
    Some((linted, failed))
}

fn parse_resource_count(msg: &str, prefix: &str) -> Option<usize> {
    let rest = msg.strip_prefix(prefix)?;
    let (num_str, tail) = rest.split_once(' ')?;
    if !tail.starts_with("resource(s)") {
        return None;
    }
    num_str.parse::<usize>().ok()
}

fn parse_debug_hook_exec(msg: &str) -> Option<(&str, &str)> {
    let rest = msg.strip_prefix("executing ")?;
    let (_, after_num) = rest.split_once(' ')?;
    let (phase, after_phase) = after_num.split_once(" hooks for ")?;
    let target = after_phase.trim();
    if !phase.is_empty() && !target.is_empty() {
        Some((phase, target))
    } else {
        None
    }
}

fn extract_failed_hook(msg: &str) -> Option<(&'static str, &str)> {
    for phase in [
        "pre-install",
        "post-install",
        "pre-upgrade",
        "post-upgrade",
        "pre-delete",
        "post-delete",
        "pre-rollback",
        "post-rollback",
    ] {
        let needle = format!("failed {phase}");
        if contains_ascii_ignore_case(msg.as_bytes(), needle.as_bytes()) {
            let target = msg
                .split_once("job ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .map(|t| t.trim_matches(|c| c == '"' || c == '\'' || c == ':'))
                .filter(|t| !t.is_empty())
                .unwrap_or("hook");
            return Some((phase, target));
        }
    }
    None
}

fn extract_release_after_word<'a>(msg: &'a str, marker: &str) -> Option<&'a str> {
    let lower = msg.to_ascii_lowercase();
    let idx = lower.find(marker)?;
    let rest = &msg[idx + marker.len()..];
    let token = rest
        .split_whitespace()
        .next()?
        .trim_matches(|c| c == '"' || c == '\'' || c == ',');
    (!token.is_empty()).then_some(token)
}

pub fn extract_template_path(text: &str) -> Option<&str> {
    if let Some(idx) = text.find("YAML parse error on ") {
        let rest = &text[idx + 20..];
        let end = rest.find(": ")?;
        let path = rest[..end].trim();
        if !path.is_empty() && !path.contains(' ') {
            return Some(path);
        }
    }
    for marker in ["parse error at (", "execution error at ("] {
        if let Some(idx) = text.find(marker) {
            let rest = &text[idx + marker.len()..];
            let end = rest.find(')')?;
            let path = rest[..end].trim();
            if !path.is_empty() && !path.contains(' ') {
                return Some(path);
            }
        }
    }
    if let Some(idx) = text.find("template: ") {
        let rest = &text[idx + 10..];
        let end = rest
            .find(": ")
            .or_else(|| rest.find(' '))
            .unwrap_or(rest.len());
        let path = rest[..end].trim_end_matches(':').trim();
        if !path.is_empty()
            && !path.contains(' ')
            && (path.contains('/') || path.contains(".yaml") || path.contains(".tpl"))
        {
            return Some(path);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{HelmLineKind, HelmOp, ResourceDelta, extract_template_path, parse_line_detailed};
    use crate::source::Severity;

    #[test]
    fn extracts_template_paths_from_yaml_and_go_template_errors() {
        assert_eq!(
            extract_template_path(
                "YAML parse error on mychart/templates/deployment.yaml: error converting YAML to JSON"
            ),
            Some("mychart/templates/deployment.yaml")
        );
        assert_eq!(
            extract_template_path(
                "UPGRADE FAILED: template: api/templates/ingress.yaml:18:24: executing \"api/templates/ingress.yaml\" at <.Values.tls.secret>: nil pointer evaluating interface {}.secret"
            ),
            Some("api/templates/ingress.yaml:18:24")
        );
        assert_eq!(
            extract_template_path(
                "execution error at (mychart/templates/configmap.yaml:12:4): missing key"
            ),
            Some("mychart/templates/configmap.yaml:12:4")
        );
    }

    #[test]
    fn parses_debug_lines_as_debug_severity_with_resource_counts() {
        let line = "client.go:142: [debug] creating 5 resource(s)";
        let detailed = parse_line_detailed(line);
        assert_eq!(detailed.parsed.severity, Severity::Debug);
        assert_eq!(detailed.parsed.component, Some("client.go:142"));
        assert_eq!(
            detailed.kind,
            HelmLineKind::DebugResourceDelta {
                delta: ResourceDelta::Created(5)
            }
        );
    }

    #[test]
    fn parses_helmfile_upgrade_line() {
        let line = "Upgrading release=payments, chart=charts/payments, namespace=prod";
        let detailed = parse_line_detailed(line);
        assert_eq!(detailed.parsed.component, Some("payments"));
        assert_eq!(
            detailed.kind,
            HelmLineKind::HelmfileRelease {
                op: HelmOp::Upgrade,
                release: "payments",
                chart: Some("charts/payments"),
                namespace: Some("prod"),
            }
        );
    }
}
