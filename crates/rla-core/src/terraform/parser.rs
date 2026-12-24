use crate::rules::{contains_ascii_ignore_case, infer_severity_from_text};
use crate::source::{ParsedLine, Severity};
use crate::terraform::json::{extract_json_object, extract_json_raw_str};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTerraformLine<'a> {
    pub parsed: ParsedLine<'a>,
    pub kind: TerraformLineKind<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerraformLineKind<'a> {
    None,
    Json {
        raw_trimmed: &'a str,
        msg_type: Option<&'a str>,
        diag_obj: Option<&'a str>,
        hook_obj: Option<&'a str>,
        change_obj: Option<&'a str>,
    },
    TfLogErrorVertex {
        addr: &'a str,
    },
    PlanAction {
        addr: &'a str,
        action: PlanAction,
    },
    Lifecycle(LifecycleLine<'a>),
    PlanBanner(PlanSummaryCounts),
    ApplyBanner(ApplySummaryCounts),
    DestroyBanner(usize),
    NoChanges,
    Text {
        inner: &'a str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanAction {
    Create,
    Update,
    Destroy,
    Replace,
    Import,
    Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleKind {
    Refresh,
    ReadStart,
    ReadComplete(u64),
    CreateStart,
    ModifyStart,
    DestroyStart,
    CreateComplete(u64),
    ModifyComplete(u64),
    DestroyComplete(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleLine<'a> {
    pub addr: &'a str,
    pub kind: LifecycleKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanSummaryCounts {
    pub to_add: usize,
    pub to_change: usize,
    pub to_destroy: usize,
    pub to_import: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplySummaryCounts {
    pub added: usize,
    pub changed: usize,
    pub destroyed: usize,
    pub imported: usize,
}

pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    parse_line_detailed(raw).parsed
}

pub fn parse_line_detailed(raw: &str) -> ParsedTerraformLine<'_> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::None,
        };
    }

    if looks_like_tf_json(trimmed) {
        return parse_json_line(raw, trimmed);
    }

    if let Some(detailed) = parse_tf_log_line(raw, trimmed) {
        return detailed;
    }

    if trimmed == "╷" || trimmed == "╵" || trimmed == "│" || trimmed == "|" {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: "",
                raw,
            },
            kind: TerraformLineKind::None,
        };
    }
    if is_box_content_line(trimmed) {
        let inner = strip_box_prefix(trimmed).trim();
        let parsed = if let Some(rest) = inner.strip_prefix("Error:") {
            ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Error,
                message: rest.trim_start(),
                raw,
            }
        } else if let Some(rest) = inner.strip_prefix("Warning:") {
            ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Warning,
                message: rest.trim_start(),
                raw,
            }
        } else if let Some(rest) = inner.strip_prefix("with ") {
            let addr = rest.trim_end_matches(',').trim();
            let comp = is_valid_resource_address(addr).then_some(addr);
            ParsedLine {
                timestamp: None,
                component: comp,
                severity: Severity::Debug,
                message: inner,
                raw,
            }
        } else if is_diagnostic_metadata_line(inner) {
            ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: inner,
                raw,
            }
        } else {
            ParsedLine {
                timestamp: None,
                component: None,
                severity: infer_severity_from_text(inner),
                message: inner,
                raw,
            }
        };
        return ParsedTerraformLine {
            parsed,
            kind: TerraformLineKind::Text { inner },
        };
    }

    if let Some(rest) = trimmed.strip_prefix("Error:") {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Error,
                message: rest.trim_start(),
                raw,
            },
            kind: TerraformLineKind::Text { inner: trimmed },
        };
    }
    if let Some(rest) = trimmed.strip_prefix("Warning:") {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Warning,
                message: rest.trim_start(),
                raw,
            },
            kind: TerraformLineKind::Text { inner: trimmed },
        };
    }

    if let Some((addr, action)) = parse_plan_action_header(trimmed) {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: Some(addr),
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::PlanAction { addr, action },
        };
    }

    // Keep plan diff lines at Debug so attributes like `error_document = "error.html"` don't trigger errors.
    if is_plan_diff_body_line(trimmed) {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::None,
        };
    }

    if let Some(lifecycle) = parse_lifecycle_line(trimmed) {
        let severity = match lifecycle.kind {
            LifecycleKind::Refresh => Severity::Debug,
            _ => Severity::Info,
        };
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: Some(lifecycle.addr),
                severity,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::Lifecycle(lifecycle),
        };
    }
    if let Some((addr, rest)) = split_resource_colon(trimmed)
        && (rest.starts_with("Still creating...")
            || rest.starts_with("Still modifying...")
            || rest.starts_with("Still destroying...")
            || rest.starts_with("Still reading..."))
    {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: Some(addr),
                severity: Severity::Debug,
                message: rest,
                raw,
            },
            kind: TerraformLineKind::None,
        };
    }

    if contains_ascii_ignore_case(
        trimmed.as_bytes(),
        b"no changes. your infrastructure matches",
    ) {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::NoChanges,
        };
    }
    if let Some(counts) = parse_plan_summary_banner(trimmed) {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::PlanBanner(counts),
        };
    }
    if let Some(counts) = parse_apply_summary_banner(trimmed) {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::ApplyBanner(counts),
        };
    }
    if let Some(destroyed) = parse_destroy_summary_banner(trimmed) {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::DestroyBanner(destroyed),
        };
    }
    if trimmed.starts_with("No changes.") {
        return ParsedTerraformLine {
            parsed: ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Info,
                message: trimmed,
                raw,
            },
            kind: TerraformLineKind::Text { inner: trimmed },
        };
    }

    ParsedTerraformLine {
        parsed: ParsedLine {
            timestamp: None,
            component: None,
            severity: infer_severity_from_text(trimmed),
            message: trimmed,
            raw,
        },
        kind: TerraformLineKind::Text { inner: trimmed },
    }
}

fn looks_like_tf_json(trimmed: &str) -> bool {
    trimmed.starts_with('{') && (trimmed.contains("\"@level\"") || trimmed.contains("\"@module\""))
}

fn parse_json_line<'a>(raw: &'a str, trimmed: &'a str) -> ParsedTerraformLine<'a> {
    let timestamp = extract_json_raw_str(trimmed, "@timestamp");
    let msg_type = extract_json_raw_str(trimmed, "type");
    let level = extract_json_raw_str(trimmed, "@level");
    let diag_obj = extract_json_object(trimmed, "diagnostic");
    let hook_obj = extract_json_object(trimmed, "hook");
    let change_obj = extract_json_object(trimmed, "change");

    let component = diag_obj
        .and_then(|d| extract_json_raw_str(d, "address"))
        .or_else(|| {
            hook_obj
                .and_then(|h| extract_json_object(h, "resource"))
                .and_then(|r| extract_json_raw_str(r, "addr"))
        })
        .or_else(|| {
            change_obj
                .and_then(|c| extract_json_object(c, "resource"))
                .and_then(|r| extract_json_raw_str(r, "addr"))
        });

    let message = extract_json_raw_str(trimmed, "@message")
        .or_else(|| diag_obj.and_then(|d| extract_json_raw_str(d, "summary")))
        .unwrap_or(trimmed);

    let severity = if msg_type == Some("apply_progress") {
        Severity::Debug
    } else {
        match level {
            Some("error") => Severity::Error,
            Some("warn") | Some("warning") => Severity::Warning,
            Some("info") => Severity::Info,
            Some("debug") | Some("trace") => Severity::Debug,
            _ => infer_severity_from_text(message),
        }
    };

    ParsedTerraformLine {
        parsed: ParsedLine {
            timestamp,
            component,
            severity,
            message,
            raw,
        },
        kind: TerraformLineKind::Json {
            raw_trimmed: trimmed,
            msg_type,
            diag_obj,
            hook_obj,
            change_obj,
        },
    }
}

fn parse_tf_log_line<'a>(raw: &'a str, trimmed: &'a str) -> Option<ParsedTerraformLine<'a>> {
    let b = trimmed.as_bytes();
    if b.len() < 24 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    let space_idx = trimmed.find(' ')?;
    let timestamp = &trimmed[..space_idx];
    let after_ts = trimmed[space_idx..].trim_start();
    let after_open = after_ts.strip_prefix('[')?;
    let close_idx = after_open.find(']')?;
    let level_token = &after_open[..close_idx];
    let severity = match level_token {
        "TRACE" | "DEBUG" => Severity::Debug,
        "INFO" => Severity::Info,
        "WARN" => Severity::Warning,
        "ERROR" => Severity::Error,
        _ => return None,
    };
    let rest = after_open[close_idx + 1..].trim_start();

    let mut error_vertex = None;
    let (component, message) = if rest.starts_with("plugin.") {
        match rest.split_once(':') {
            Some((comp, msg)) => (Some(comp.trim()), msg.trim_start()),
            None => (None, rest),
        }
    } else if let Some(addr) = extract_tf_log_error_vertex(rest) {
        if severity == Severity::Error {
            error_vertex = Some(addr);
        }
        (Some(addr), rest)
    } else {
        (None, rest)
    };

    let kind = match error_vertex {
        Some(addr) => TerraformLineKind::TfLogErrorVertex { addr },
        None => TerraformLineKind::None,
    };

    Some(ParsedTerraformLine {
        parsed: ParsedLine {
            timestamp: Some(timestamp),
            component,
            severity,
            message,
            raw,
        },
        kind,
    })
}

fn extract_tf_log_error_vertex(text: &str) -> Option<&str> {
    let idx = text.find("vertex \"")?;
    let after = &text[idx + 8..];
    let end_quote = after.find('"')?;
    let addr = &after[..end_quote];
    let tail = after[end_quote + 1..].trim_start();
    if tail.starts_with("error:") && is_valid_resource_address(addr) {
        Some(addr)
    } else {
        None
    }
}

fn is_box_content_line(trimmed: &str) -> bool {
    trimmed.starts_with("│") || trimmed.starts_with("| ")
}

fn strip_box_prefix(trimmed: &str) -> &str {
    if let Some(rest) = trimmed.strip_prefix('│') {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("| ") {
        rest
    } else {
        trimmed
    }
}

fn is_diagnostic_metadata_line(inner: &str) -> bool {
    if inner.starts_with("on ") && inner.contains(" line ") {
        return true;
    }
    if inner.starts_with("Lock Info:")
        || inner.starts_with("ID:")
        || inner.starts_with("Path:")
        || inner.starts_with("Operation:")
        || inner.starts_with("Who:")
        || inner.starts_with("Version:")
        || inner.starts_with("Created:")
        || inner.starts_with("Info:")
    {
        return true;
    }
    if let Some((prefix, _)) = inner.split_once(':')
        && !prefix.is_empty()
        && prefix.bytes().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

fn is_plan_diff_body_line(trimmed: &str) -> bool {
    trimmed.starts_with("+ ")
        || trimmed.starts_with("- ")
        || trimmed.starts_with("~ ")
        || trimmed.starts_with("-/+ ")
        || trimmed.starts_with("+/- ")
        || trimmed.starts_with("<= ")
        || trimmed.starts_with("# (")
        || matches!(trimmed, "+" | "-" | "~" | "{" | "}" | "[" | "]")
}

fn parse_plan_action_header(inner: &str) -> Option<(&str, PlanAction)> {
    let rest = inner.strip_prefix("# ")?;
    let mut parts = rest.splitn(2, ' ');
    let addr = parts.next()?.trim();
    let tail = parts.next()?.trim();
    if !is_valid_resource_address(addr) {
        return None;
    }
    let action = if tail.starts_with("will be created") {
        PlanAction::Create
    } else if tail.starts_with("will be updated in-place") {
        PlanAction::Update
    } else if tail.starts_with("will be destroyed") {
        PlanAction::Destroy
    } else if tail.starts_with("will be imported") {
        PlanAction::Import
    } else if tail.starts_with("will be read during apply") {
        PlanAction::Read
    } else if tail.starts_with("must be replaced")
        || tail.starts_with("is tainted")
        || tail.contains("must be replaced")
    {
        PlanAction::Replace
    } else {
        return None;
    };
    Some((addr, action))
}

fn split_resource_colon(line: &str) -> Option<(&str, &str)> {
    let (addr, rest) = line.split_once(": ")?;
    let addr = addr.trim();
    if !is_valid_resource_address(addr) {
        return None;
    }
    Some((addr, rest.trim()))
}

fn parse_lifecycle_line(inner: &str) -> Option<LifecycleLine<'_>> {
    let (addr, rest) = split_resource_colon(inner)?;
    let kind = if rest.starts_with("Refreshing state...") {
        LifecycleKind::Refresh
    } else if rest.starts_with("Reading...") {
        LifecycleKind::ReadStart
    } else if let Some(after) = rest.strip_prefix("Read complete after ") {
        LifecycleKind::ReadComplete(parse_duration_secs(after))
    } else if rest.starts_with("Creating...") {
        LifecycleKind::CreateStart
    } else if rest.starts_with("Modifying...") {
        LifecycleKind::ModifyStart
    } else if rest.starts_with("Destroying...") {
        LifecycleKind::DestroyStart
    } else if let Some(after) = rest.strip_prefix("Creation complete after ") {
        LifecycleKind::CreateComplete(parse_duration_secs(after))
    } else if let Some(after) = rest.strip_prefix("Modifications complete after ") {
        LifecycleKind::ModifyComplete(parse_duration_secs(after))
    } else {
        let after = rest.strip_prefix("Destruction complete after ")?;
        LifecycleKind::DestroyComplete(parse_duration_secs(after))
    };
    Some(LifecycleLine { addr, kind })
}

fn parse_plan_summary_banner(inner: &str) -> Option<PlanSummaryCounts> {
    let rest = inner.strip_prefix("Plan: ")?;
    let mut counts = PlanSummaryCounts {
        to_add: 0,
        to_change: 0,
        to_destroy: 0,
        to_import: 0,
    };
    let mut matched = false;
    for part in rest.trim_end_matches('.').split(',') {
        let seg = part.trim();
        let Some((num_str, label)) = seg.split_once(' ') else {
            continue;
        };
        let Ok(num) = num_str.parse::<usize>() else {
            continue;
        };
        match label.trim() {
            "to add" => {
                counts.to_add = num;
                matched = true;
            }
            "to change" => {
                counts.to_change = num;
                matched = true;
            }
            "to destroy" => {
                counts.to_destroy = num;
                matched = true;
            }
            "to import" => {
                counts.to_import = num;
                matched = true;
            }
            _ => {}
        }
    }
    matched.then_some(counts)
}

fn parse_apply_summary_banner(inner: &str) -> Option<ApplySummaryCounts> {
    let rest = inner
        .strip_prefix("Apply complete! Resources: ")
        .or_else(|| inner.strip_prefix("Apply complete! "))?;
    let mut counts = ApplySummaryCounts {
        added: 0,
        changed: 0,
        destroyed: 0,
        imported: 0,
    };
    let mut matched = false;
    for part in rest.trim_end_matches('.').split(',') {
        let seg = part.trim();
        let Some((num_str, label)) = seg.split_once(' ') else {
            continue;
        };
        let Ok(num) = num_str.parse::<usize>() else {
            continue;
        };
        match label.trim() {
            "added" => {
                counts.added = num;
                matched = true;
            }
            "changed" => {
                counts.changed = num;
                matched = true;
            }
            "destroyed" => {
                counts.destroyed = num;
                matched = true;
            }
            "imported" => {
                counts.imported = num;
                matched = true;
            }
            _ => {}
        }
    }
    matched.then_some(counts)
}

fn parse_destroy_summary_banner(inner: &str) -> Option<usize> {
    let rest = inner.strip_prefix("Destroy complete! Resources: ")?;
    let (num_str, label) = rest.trim_end_matches('.').split_once(' ')?;
    if label.trim() != "destroyed" {
        return None;
    }
    num_str.parse::<usize>().ok()
}

pub fn extract_text_version(inner: &str) -> Option<String> {
    if let Some(rest) = inner.strip_prefix("Terraform v") {
        let ver = rest.split_whitespace().next()?;
        return is_version_token(ver).then(|| ver.to_owned());
    }
    if let Some(rest) = inner.strip_prefix("OpenTofu v") {
        let ver = rest.split_whitespace().next()?;
        return is_version_token(ver).then(|| format!("OpenTofu {ver}"));
    }
    if let Some(rest) = inner.strip_prefix("Terraform version:") {
        let ver = rest
            .trim()
            .trim_start_matches('v')
            .split_whitespace()
            .next()?;
        return is_version_token(ver).then(|| ver.to_owned());
    }
    None
}

fn is_version_token(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && token.contains('.')
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

pub fn looks_like_lock_id(token: &str) -> bool {
    token.len() >= 8
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn parse_duration_secs(text: &str) -> u64 {
    let token = text
        .split(|c: char| c.is_whitespace() || c == '[' || c == ',')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    let bytes = token.as_bytes();
    let mut i = 0usize;
    let mut total = 0u64;

    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            break;
        }
        let Ok(value) = token[start..i].parse::<u64>() else {
            break;
        };
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        match &token[unit_start..i] {
            "h" => total = total.saturating_add(value.saturating_mul(3600)),
            "m" => total = total.saturating_add(value.saturating_mul(60)),
            "s" => total = total.saturating_add(value),
            "ms" => {}
            _ => break,
        }
    }
    total
}

fn strip_module_and_data_prefix(mut addr: &str) -> &str {
    loop {
        if let Some(rest) = addr.strip_prefix("module.") {
            let bytes = rest.as_bytes();
            let mut i = 0usize;
            let mut in_bracket = false;
            let mut dot_pos = None;
            while i < bytes.len() {
                match bytes[i] {
                    b'[' => in_bracket = true,
                    b']' => in_bracket = false,
                    b'.' if !in_bracket => {
                        dot_pos = Some(i);
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
            if let Some(pos) = dot_pos {
                addr = &rest[pos + 1..];
                continue;
            }
            return "";
        }
        break;
    }
    addr.strip_prefix("data.").unwrap_or(addr)
}

pub fn is_valid_resource_address(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > 256 || addr.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let stripped = strip_module_and_data_prefix(addr);
    let Some((res_type, res_name)) = stripped.split_once('.') else {
        return false;
    };
    if res_name.is_empty() || !res_type.contains('_') {
        return false;
    }
    res_type
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !res_type.starts_with('_')
        && res_name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn extract_provider(addr: &str) -> Option<&str> {
    let stripped = strip_module_and_data_prefix(addr);
    let (res_type, _) = stripped.split_once('.')?;
    let (provider, _) = res_type.split_once('_')?;
    if !provider.is_empty()
        && provider
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        Some(provider)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_provider, parse_duration_secs, parse_line};
    use crate::source::Severity;
    use crate::terraform::rules::rules;

    #[test]
    fn hcl_diff_body_does_not_trigger_false_errors() {
        let lines = [
            "  + resource_name = \"web\"",
            "  + error_document = \"error.html\"",
            "  ~ description    = \"old\" -> \"failed check\"",
            "  - tags           = {}",
            "  -/+ id           = \"abc\" -> (known after apply)",
            "  # (2 unchanged attributes hidden)",
        ];
        for line in lines {
            let parsed = parse_line(line);
            assert_eq!(parsed.severity, Severity::Debug, "line: {line}");
            assert!(rules().match_error(parsed.raw).is_none(), "line: {line}");
        }
    }

    #[test]
    fn provider_and_duration_helpers_handle_modules_and_units() {
        assert_eq!(extract_provider("aws_instance.web"), Some("aws"));
        assert_eq!(
            extract_provider("module.vpc[0].aws_subnet.priv[\"a\"]"),
            Some("aws")
        );
        assert_eq!(
            extract_provider("data.google_project.current"),
            Some("google")
        );
        assert_eq!(parse_duration_secs("1h2m3s"), 3723);
        assert_eq!(parse_duration_secs("1m30s [id=123]"), 90);
        assert_eq!(parse_duration_secs("450ms"), 0);
    }
}
