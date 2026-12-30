use std::io::{self, Write};

use rla_core::HelmAnalytics;

use crate::render::Palette;

pub fn render_helm_analytics(
    helm: &HelmAnalytics,
    p: &Palette,
    writer: &mut impl Write,
) -> io::Result<()> {
    let (bold, dim, reset, red, yellow, green, cyan) =
        (p.bold, p.dim, p.reset, p.red, p.yellow, p.green, p.cyan);

    writeln!(writer)?;
    writeln!(writer, "{bold}Helm Analytics:{reset}")?;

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
            writeln!(writer, "  {dim}operation:{reset} {cyan}{op}{reset}")?;
        } else {
            writeln!(
                writer,
                "  {dim}operation:{reset} {cyan}{op}{reset} ({})",
                details.join(", ")
            )?;
        }
    }

    if helm.chart.is_some() || helm.chart_version.is_some() {
        let chart = match (&helm.chart, &helm.chart_version) {
            (Some(name), Some(ver)) => format!("{name} ({ver})"),
            (Some(name), None) => name.clone(),
            (None, Some(ver)) => format!("version {ver}"),
            (None, None) => unreachable!(),
        };
        writeln!(writer, "  {dim}chart:{reset}     {chart}")?;
    }

    if let Some(status) = &helm.status {
        let status_color = if status.eq_ignore_ascii_case("deployed") {
            green
        } else if status.eq_ignore_ascii_case("failed") || status.starts_with("pending-") {
            red
        } else {
            yellow
        };
        writeln!(
            writer,
            "  {dim}status:{reset}    {status_color}{status}{reset}"
        )?;
    }

    if helm.atomic_rollback {
        writeln!(
            writer,
            "  {dim}rollback:{reset}  {yellow}rolled back automatically (--atomic){reset}"
        )?;
    } else if helm.rolled_back {
        writeln!(
            writer,
            "  {dim}rollback:{reset}  {yellow}release rollback executed{reset}"
        )?;
    }

    if let Some(timeout) = &helm.wait_timeout {
        writeln!(writer, "  {dim}timeout:{reset}   {timeout}")?;
    }

    if helm.resources_created > 0 || helm.resources_updated > 0 || helm.resources_deleted > 0 {
        writeln!(
            writer,
            "  {dim}resources:{reset} {green}+{} created{reset}, {yellow}~{} updated{reset}, {red}-{} deleted{reset}",
            helm.resources_created, helm.resources_updated, helm.resources_deleted
        )?;
    }

    if helm.lint_charts > 0 || helm.lint_failed_charts > 0 {
        let color = if helm.lint_failed_charts > 0 {
            red
        } else {
            green
        };
        writeln!(
            writer,
            "  {dim}lint:{reset}      {} chart(s) linted, {color}{} failed{reset}",
            helm.lint_charts, helm.lint_failed_charts
        )?;
    }

    if !helm.hooks.is_empty() {
        writeln!(writer, "  {dim}hooks:{reset}")?;
        let display_cap = 10usize;
        for hook in helm.hooks.iter().take(display_cap) {
            if hook.status == "failed" {
                writeln!(
                    writer,
                    "    {red}[FAILED]{reset} {} ({})",
                    hook.phase, hook.target
                )?;
            } else {
                writeln!(
                    writer,
                    "    {green}[OK]{reset} {} ({})",
                    hook.phase, hook.target
                )?;
            }
        }
        if helm.hooks.len() > display_cap {
            writeln!(
                writer,
                "    {dim}... and {} more hook(s){reset}",
                helm.hooks.len() - display_cap
            )?;
        }
    }

    if !helm.failed_templates.is_empty() {
        writeln!(writer, "  {dim}failed templates:{reset}")?;
        let display_cap = 10usize;
        for path in helm.failed_templates.iter().take(display_cap) {
            writeln!(writer, "    {red}{path}{reset}")?;
        }
        if helm.failed_templates.len() > display_cap {
            writeln!(
                writer,
                "    {dim}... and {} more template(s){reset}",
                helm.failed_templates.len() - display_cap
            )?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use rla_core::{AnalyzeOptions, analyze_bytes};

    use crate::render::render_report;

    #[test]
    fn renders_helm_analytics_summary() {
        let logs = "\
upgrade.go:144: [debug] Original chart version: \"1.4.0\"\n\
client.go:142: [debug] creating 2 resource(s)\n\
hooks.go:167: [debug] executing 1 pre-upgrade hooks for db-migrate\n\
Error: UPGRADE FAILED: failed pre-upgrade: job db-migrate failed\n\
Error: UPGRADE FAILED: template: api/templates/ingress.yaml:18:24: executing \"api/templates/ingress.yaml\" at <.Values.tls.secret>: nil pointer evaluating interface {}.secret\n\
Error: release my-api failed, and has been rolled back due to atomic being set\n\
NAME: my-api\n\
NAMESPACE: prod\n\
REVISION: 4\n";

        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        let mut buf = Vec::new();
        render_report(&report, false, &mut buf).expect("render report");
        let output = String::from_utf8(buf).expect("utf8 output");

        assert!(output.contains("Helm Analytics:"));
        assert!(output.contains("upgrade (release my-api, ns prod, rev 4)"));
        assert!(output.contains("rolled back automatically (--atomic)"));
        assert!(output.contains("+2 created"));
        assert!(output.contains("[FAILED] pre-upgrade (db-migrate)"));
        assert!(output.contains("api/templates/ingress.yaml:18:24"));
    }
}
