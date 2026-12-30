use std::fmt::Write as _;

use rla_core::{HelmAnalytics, LogReport, TerraformAnalytics};

use crate::ci::GateEvaluation;

const TRUNCATION_NOTICE: &str =
    "\n\n> _Summary truncated to stay within the 1 MiB step summary limit._\n";

pub fn render_markdown_report(
    report: &LogReport,
    gate: Option<&GateEvaluation>,
    max_bytes: usize,
) -> String {
    let mut out = String::new();

    let _ = writeln!(
        out,
        "### RLA Report — `{}` (**{}**)",
        report.source,
        report.health.label()
    );
    let _ = writeln!(out);

    if let Some(cmd) = &report.command {
        match report.exit_code {
            Some(code) => {
                let _ = writeln!(out, "- **Command:** {} (exit {code})", inline_code(cmd));
            }
            None => {
                let _ = writeln!(out, "- **Command:** {}", inline_code(cmd));
            }
        }
    }

    let _ = writeln!(
        out,
        "- **Processed:** {} lines ({} errors, {} warnings, {} ok) in {:.2} ms ({:.1} MB/s, {} thread{})",
        report.stats.non_empty_lines,
        report.stats.error_lines,
        report.stats.warning_lines,
        report.stats.info_lines,
        report.stats.elapsed_ms,
        report.stats.throughput_mb_s,
        report.stats.threads_used,
        if report.stats.threads_used == 1 {
            ""
        } else {
            "s"
        }
    );

    if let Some(eval) = gate {
        let outcome = if eval.passed {
            "PASSED".to_owned()
        } else {
            format!("FAILED (exit {})", eval.exit_code)
        };
        let _ = writeln!(
            out,
            "- **CI Gate (`--fail-on {}`):** {outcome}",
            eval.threshold.as_str()
        );
    }

    if let Some(tf) = &report.terraform {
        render_terraform_markdown(tf, &mut out);
    }

    if let Some(helm) = &report.helm {
        render_helm_markdown(helm, &mut out);
    }

    if !report.findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "#### Detected Issues & Common Fixes");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Severity | Issue | Count | Components | Common Fix |"
        );
        let _ = writeln!(out, "| --- | --- | ---: | --- | --- |");
        for finding in &report.findings {
            let comps = if finding.components.is_empty() {
                "—".to_owned()
            } else {
                escape_md_cell(&finding.components.join(", "))
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} |",
                finding.severity.label(),
                escape_md_cell(&finding.title),
                finding.count,
                comps,
                escape_md_cell(&finding.common_fix)
            );
        }

        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "<details><summary>Root-cause details & sample logs</summary>"
        );
        let _ = writeln!(out);
        for finding in &report.findings {
            let comps = if finding.components.is_empty() {
                String::new()
            } else {
                format!(" [{}]", finding.components.join(", "))
            };
            let _ = writeln!(
                out,
                "- **`[{}]` {}** (x{}){comps}",
                finding.severity.label(),
                escape_md_text(&finding.title),
                finding.count
            );
            let _ = writeln!(
                out,
                "  - **Cause:** {}",
                escape_md_text(&finding.explanation)
            );
            let _ = writeln!(out, "  - **Fix:** {}", escape_md_text(&finding.common_fix));
            let _ = writeln!(out, "  - **Log:** {}", inline_code(&finding.sample_line));
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "</details>");
    }

    if !report.unknown_errors.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "#### Other Errors / Warnings");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Severity | Count | Components | Sample |");
        let _ = writeln!(out, "| --- | ---: | --- | --- |");
        let display_cap = 10usize;
        for group in report.unknown_errors.iter().take(display_cap) {
            let comps = if group.components.is_empty() {
                "—".to_owned()
            } else {
                escape_md_cell(&group.components.join(", "))
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                group.severity.label(),
                group.count,
                comps,
                escape_md_cell(&inline_code(&group.sample_line))
            );
        }
        if report.unknown_errors.len() > display_cap {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "_... and {} more grouped errors/warnings (export JSON for full list)._",
                report.unknown_errors.len() - display_cap
            );
        }
    }

    let _ = writeln!(out);
    if report.findings.is_empty() && report.unknown_errors.is_empty() {
        let _ = writeln!(out, "#### Summary: Logs look healthy");
    } else {
        let _ = writeln!(out, "#### Main Events (condensed)");
    }
    let _ = writeln!(out);

    if report.main_events.is_empty() {
        let _ = writeln!(
            out,
            "- No milestone events extracted ({} routine lines collapsed).",
            report.stats.collapsed_noise_lines
        );
    } else {
        for event in &report.main_events {
            let comp = event
                .component
                .as_deref()
                .map(|c| format!(" [{c}]"))
                .unwrap_or_default();
            let sample = event
                .sample_line
                .as_deref()
                .map(|s| format!(" — {}", inline_code(s)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- `[{}]` {}{} (x{}){sample}",
                event.category,
                escape_md_text(&event.summary),
                comp,
                event.count
            );
        }
        if report.stats.collapsed_noise_lines > 0 {
            let _ = writeln!(
                out,
                "- _({} routine/noise lines collapsed)_",
                report.stats.collapsed_noise_lines
            );
        }
    }

    truncate_markdown_bytes(out, max_bytes)
}

fn render_terraform_markdown(tf: &TerraformAnalytics, out: &mut String) {
    let _ = writeln!(out);
    let _ = writeln!(out, "#### Terraform Analytics");
    let _ = writeln!(out);

    if tf.operation.is_some() || tf.version.is_some() {
        let op = tf.operation.as_deref().unwrap_or("unknown");
        match &tf.version {
            Some(ver) => {
                let _ = writeln!(out, "- **Operation:** `{op}` ({ver})");
            }
            None => {
                let _ = writeln!(out, "- **Operation:** `{op}`");
            }
        }
    }

    let c = &tf.changes;
    if tf.no_changes && !tf.has_plan_changes() {
        let _ = writeln!(out, "- **Planned:** no changes");
    } else if tf.has_plan_changes() {
        let mut extras = Vec::new();
        if c.to_replace > 0 {
            extras.push(format!("+/-{} replace", c.to_replace));
        }
        if c.to_import > 0 {
            extras.push(format!("+{} import", c.to_import));
        }
        let extra_suffix = if extras.is_empty() {
            String::new()
        } else {
            format!(", {}", extras.join(", "))
        };
        let _ = writeln!(
            out,
            "- **Planned:** +{} add, ~{} change, -{} destroy{extra_suffix}",
            c.to_add, c.to_change, c.to_destroy
        );
    }

    if c.added > 0 || c.changed > 0 || c.destroyed > 0 || c.imported > 0 {
        let import_suffix = if c.imported > 0 {
            format!(", +{} imported", c.imported)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "- **Applied:** +{} added, ~{} changed, -{} destroyed{import_suffix}",
            c.added, c.changed, c.destroyed
        );
    }

    if tf.drift_detected {
        let _ = writeln!(out, "- **Drift:** objects changed outside Terraform");
    }

    if let Some(lock_id) = &tf.state_lock_id {
        let _ = writeln!(
            out,
            "- **Lock ID:** `{lock_id}` (unlock: `terraform force-unlock {lock_id}`)"
        );
    }

    let display_cap = 10usize;
    if !tf.destructive_resources.is_empty() {
        let _ = writeln!(out, "- **Destructive actions:**");
        for item in tf.destructive_resources.iter().take(display_cap) {
            let tag = if item.action == "replace" {
                "REPLACE"
            } else {
                "DESTROY"
            };
            let _ = writeln!(out, "  - `[{tag}]` {}", inline_code(&item.address));
        }
        if tf.destructive_resources.len() > display_cap {
            let _ = writeln!(
                out,
                "  - _... and {} more destructive resource(s)_",
                tf.destructive_resources.len() - display_cap
            );
        }
    }

    if !tf.errored_resources.is_empty() {
        let _ = writeln!(out, "- **Errored resources:**");
        for addr in tf.errored_resources.iter().take(display_cap) {
            let _ = writeln!(out, "  - {}", inline_code(addr));
        }
        if tf.errored_resources.len() > display_cap {
            let _ = writeln!(
                out,
                "  - _... and {} more errored resource(s)_",
                tf.errored_resources.len() - display_cap
            );
        }
    }

    if !tf.slowest_resources.is_empty() {
        let _ = writeln!(out, "- **Slowest operations:**");
        for timing in tf.slowest_resources.iter().take(5) {
            let _ = writeln!(
                out,
                "  - {} ({}) — {}",
                inline_code(&timing.address),
                timing.action,
                format_duration_secs(timing.duration_secs)
            );
        }
    }
}

fn render_helm_markdown(helm: &HelmAnalytics, out: &mut String) {
    let _ = writeln!(out);
    let _ = writeln!(out, "#### Helm Analytics");
    let _ = writeln!(out);

    if helm.operation.is_some()
        || helm.release.is_some()
        || helm.namespace.is_some()
        || helm.revision.is_some()
    {
        let op = helm.operation.as_deref().unwrap_or("unknown");
        let mut details = Vec::new();
        if let Some(rel) = &helm.release {
            details.push(format!("release {rel}"));
        }
        if let Some(ns) = &helm.namespace {
            details.push(format!("ns {ns}"));
        }
        if let Some(rev) = helm.revision {
            details.push(format!("rev {rev}"));
        }
        if details.is_empty() {
            let _ = writeln!(out, "- **Operation:** `{op}`");
        } else {
            let _ = writeln!(out, "- **Operation:** `{op}` ({})", details.join(", "));
        }
    }

    if helm.chart.is_some() || helm.chart_version.is_some() {
        let chart = match (&helm.chart, &helm.chart_version) {
            (Some(name), Some(ver)) => format!("{name} ({ver})"),
            (Some(name), None) => name.clone(),
            (None, Some(ver)) => format!("version {ver}"),
            (None, None) => unreachable!(),
        };
        let _ = writeln!(out, "- **Chart:** {}", escape_md_text(&chart));
    }

    if let Some(status) = &helm.status {
        let _ = writeln!(out, "- **Status:** `{status}`");
    }

    if helm.atomic_rollback {
        let _ = writeln!(
            out,
            "- **Rollback:** rolled back automatically (`--atomic`)"
        );
    } else if helm.rolled_back {
        let _ = writeln!(out, "- **Rollback:** release rollback executed");
    }

    if let Some(timeout) = &helm.wait_timeout {
        let _ = writeln!(out, "- **Timeout:** `{timeout}`");
    }

    if helm.resources_created > 0 || helm.resources_updated > 0 || helm.resources_deleted > 0 {
        let _ = writeln!(
            out,
            "- **Resources:** +{} created, ~{} updated, -{} deleted",
            helm.resources_created, helm.resources_updated, helm.resources_deleted
        );
    }

    if helm.lint_charts > 0 || helm.lint_failed_charts > 0 {
        let _ = writeln!(
            out,
            "- **Lint:** {} chart(s) linted, {} failed",
            helm.lint_charts, helm.lint_failed_charts
        );
    }

    let display_cap = 10usize;
    if !helm.hooks.is_empty() {
        let _ = writeln!(out, "- **Hooks:**");
        for hook in helm.hooks.iter().take(display_cap) {
            let tag = if hook.status == "failed" {
                "FAILED"
            } else {
                "OK"
            };
            let _ = writeln!(
                out,
                "  - `[{tag}]` {} ({})",
                escape_md_text(&hook.phase),
                escape_md_text(&hook.target)
            );
        }
        if helm.hooks.len() > display_cap {
            let _ = writeln!(
                out,
                "  - _... and {} more hook(s)_",
                helm.hooks.len() - display_cap
            );
        }
    }

    if !helm.failed_templates.is_empty() {
        let _ = writeln!(out, "- **Failed templates:**");
        for path in helm.failed_templates.iter().take(display_cap) {
            let _ = writeln!(out, "  - {}", inline_code(path));
        }
        if helm.failed_templates.len() > display_cap {
            let _ = writeln!(
                out,
                "  - _... and {} more template(s)_",
                helm.failed_templates.len() - display_cap
            );
        }
    }
}

fn format_duration_secs(secs: u64) -> String {
    if secs >= 3600 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h}h{m}m{s}s")
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        format!("{m}m{s}s")
    } else {
        format!("{secs}s")
    }
}

fn escape_md_text(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

fn escape_md_cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ").replace('|', "\\|")
}

fn inline_code(s: &str) -> String {
    let clean = s.replace(['\r', '\n'], " ");
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in clean.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if clean.starts_with('`') || clean.ends_with('`') {
        format!("{fence} {clean} {fence}")
    } else {
        format!("{fence}{clean}{fence}")
    }
}

fn truncate_markdown_bytes(content: String, max_bytes: usize) -> String {
    if content.len() <= max_bytes {
        return content;
    }
    if max_bytes <= TRUNCATION_NOTICE.len() {
        let mut idx = max_bytes;
        while idx > 0 && !TRUNCATION_NOTICE.is_char_boundary(idx) {
            idx -= 1;
        }
        return TRUNCATION_NOTICE[..idx].to_owned();
    }

    let keep_limit = max_bytes - TRUNCATION_NOTICE.len();
    let mut idx = keep_limit;
    while idx > 0 && !content.is_char_boundary(idx) {
        idx -= 1;
    }
    let mut truncated = content[..idx].to_owned();
    truncated.push_str(TRUNCATION_NOTICE);
    truncated
}

#[cfg(test)]
mod tests {
    use rla_core::{AnalyzeOptions, analyze_bytes};

    use super::{escape_md_cell, inline_code, render_markdown_report, truncate_markdown_bytes};
    use crate::ci::{DEFAULT_SUMMARY_CAP, evaluate_gate};
    use crate::cli::FailThreshold;

    #[test]
    fn renders_broken_docker_markdown_with_escaped_pipes_and_backticks() {
        let logs = "api-1 | 2026-12-12T06:00:00Z ERROR bind: address already in use `8080` | tcp\n";
        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        let gate = evaluate_gate(&report, FailThreshold::Error);
        let md = render_markdown_report(&report, Some(&gate), DEFAULT_SUMMARY_CAP);

        assert!(md.contains("### RLA Report — `docker` (**BROKEN**)"));
        assert!(md.contains("**CI Gate (`--fail-on error`):** FAILED (exit 3)"));
        assert!(md.contains("#### Detected Issues & Common Fixes"));
        assert!(md.contains("Host port already allocated"));
        assert!(md.contains("<details><summary>Root-cause details & sample logs</summary>"));
        assert!(md.contains(
            "``api-1 | 2026-12-12T06:00:00Z ERROR bind: address already in use `8080` | tcp``"
        ));
        assert_eq!(escape_md_cell("a|b\nc"), "a\\|b c");
        assert_eq!(inline_code("`foo`"), "`` `foo` ``");
    }

    #[test]
    fn renders_terraform_and_helm_analytics_sections() {
        let tf_logs = "\
Terraform v1.9.8\n\
Plan: 1 to add, 0 to change, 1 to destroy.\n\
  # aws_instance.web must be replaced\n\
│ Error: Error acquiring the state lock\n\
│   ID:        lock-123\n";
        let tf_report = analyze_bytes(tf_logs.as_bytes(), &AnalyzeOptions::default());
        let tf_md = render_markdown_report(&tf_report, None, DEFAULT_SUMMARY_CAP);
        assert!(tf_md.contains("#### Terraform Analytics"));
        assert!(tf_md.contains("terraform force-unlock lock-123"));
        assert!(tf_md.contains("[REPLACE]"));

        let helm_logs = "\
upgrade.go:144: [debug] Original chart version: \"2.0.0\"\n\
Error: release api failed, and has been rolled back due to atomic being set\n\
NAME: api\n\
NAMESPACE: prod\n\
REVISION: 3\n";
        let helm_report = analyze_bytes(helm_logs.as_bytes(), &AnalyzeOptions::default());
        let helm_md = render_markdown_report(&helm_report, None, DEFAULT_SUMMARY_CAP);
        assert!(helm_md.contains("#### Helm Analytics"));
        assert!(helm_md.contains("release api, ns prod, rev 3"));
        assert!(helm_md.contains("`--atomic`"));
    }

    #[test]
    fn renders_healthy_summary_without_issue_tables() {
        let logs = "api-1 | 2026-12-12T06:00:00Z INFO server listening on 0.0.0.0:8080\n";
        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        let md = render_markdown_report(&report, None, DEFAULT_SUMMARY_CAP);

        assert!(md.contains("#### Summary: Logs look healthy"));
        assert!(!md.contains("#### Detected Issues & Common Fixes"));
        assert!(!md.contains("#### Other Errors / Warnings"));
    }

    #[test]
    fn truncates_multibyte_markdown_strictly_within_byte_limit() {
        let sample = "│ Error — ".repeat(40);
        let limit = 256;
        let out = truncate_markdown_bytes(sample, limit);

        assert!(out.len() <= limit);
        assert!(out.contains("Summary truncated to stay within the 1 MiB step summary limit."));
    }
}
