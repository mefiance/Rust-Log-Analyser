use std::io::{self, Write};

use rla_core::TerraformAnalytics;

use crate::render::Palette;

pub fn render_terraform_analytics(
    tf: &TerraformAnalytics,
    p: &Palette,
    writer: &mut impl Write,
) -> io::Result<()> {
    let (bold, dim, reset, red, yellow, green, cyan) =
        (p.bold, p.dim, p.reset, p.red, p.yellow, p.green, p.cyan);

    writeln!(writer)?;
    writeln!(writer, "{bold}Terraform Analytics:{reset}")?;

    if tf.operation.is_some() || tf.version.is_some() {
        let op = tf.operation.as_deref().unwrap_or("unknown");
        match &tf.version {
            Some(ver) => writeln!(writer, "  {dim}operation:{reset} {cyan}{op}{reset} ({ver})")?,
            None => writeln!(writer, "  {dim}operation:{reset} {cyan}{op}{reset}")?,
        }
    }

    let c = &tf.changes;
    if tf.no_changes && !tf.has_plan_changes() {
        writeln!(writer, "  {dim}planned:{reset}   {green}no changes{reset}")?;
    } else if tf.has_plan_changes() {
        let mut extras = Vec::new();
        if c.to_replace > 0 {
            extras.push(format!("{yellow}+/-{} replace{reset}", c.to_replace));
        }
        if c.to_import > 0 {
            extras.push(format!("{cyan}+{} import{reset}", c.to_import));
        }
        let extra_suffix = if extras.is_empty() {
            String::new()
        } else {
            format!(", {}", extras.join(", "))
        };
        writeln!(
            writer,
            "  {dim}planned:{reset}   {green}+{} add{reset}, {yellow}~{} change{reset}, {red}-{} destroy{reset}{extra_suffix}",
            c.to_add, c.to_change, c.to_destroy
        )?;
    }

    if c.added > 0 || c.changed > 0 || c.destroyed > 0 || c.imported > 0 {
        let import_suffix = if c.imported > 0 {
            format!(", {cyan}+{} imported{reset}", c.imported)
        } else {
            String::new()
        };
        writeln!(
            writer,
            "  {dim}applied:{reset}   {green}+{} added{reset}, {yellow}~{} changed{reset}, {red}-{} destroyed{reset}{import_suffix}",
            c.added, c.changed, c.destroyed
        )?;
    }

    if tf.drift_detected {
        writeln!(
            writer,
            "  {dim}drift:{reset}     {yellow}objects changed outside Terraform{reset}"
        )?;
    }

    if let Some(lock_id) = &tf.state_lock_id {
        writeln!(
            writer,
            "  {dim}lock id:{reset}   {red}{lock_id}{reset} (unlock: `terraform force-unlock {lock_id}`)"
        )?;
    }

    if !tf.provider_breakdown.is_empty() {
        let formatted: Vec<String> = tf
            .provider_breakdown
            .iter()
            .map(|item| format!("{} ({})", item.provider, item.resource_count))
            .collect();
        writeln!(writer, "  {dim}providers:{reset} {}", formatted.join(", "))?;
    }

    if !tf.destructive_resources.is_empty() {
        writeln!(writer, "  {dim}destructive actions:{reset}")?;
        let display_cap = 10usize;
        for item in tf.destructive_resources.iter().take(display_cap) {
            if item.action == "replace" {
                writeln!(writer, "    {yellow}[REPLACE]{reset} {}", item.address)?;
            } else {
                writeln!(writer, "    {red}[DESTROY]{reset} {}", item.address)?;
            }
        }
        if tf.destructive_resources.len() > display_cap {
            writeln!(
                writer,
                "    {dim}... and {} more destructive resource(s){reset}",
                tf.destructive_resources.len() - display_cap
            )?;
        }
    }

    if !tf.errored_resources.is_empty() {
        writeln!(writer, "  {dim}errored resources:{reset}")?;
        let display_cap = 10usize;
        for addr in tf.errored_resources.iter().take(display_cap) {
            writeln!(writer, "    {red}{addr}{reset}")?;
        }
        if tf.errored_resources.len() > display_cap {
            writeln!(
                writer,
                "    {dim}... and {} more errored resource(s){reset}",
                tf.errored_resources.len() - display_cap
            )?;
        }
    }

    if !tf.slowest_resources.is_empty() {
        writeln!(writer, "  {dim}slowest operations:{reset}")?;
        for timing in tf.slowest_resources.iter().take(5) {
            writeln!(
                writer,
                "    {} ({}) - {}",
                timing.address,
                timing.action,
                format_duration_secs(timing.duration_secs)
            )?;
        }
    }

    Ok(())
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

#[cfg(test)]
mod tests {
    use rla_core::{AnalyzeOptions, analyze_bytes};

    use super::format_duration_secs;
    use crate::render::render_report;

    #[test]
    fn renders_terraform_analytics_with_ascii_markers() {
        let logs = "\
Terraform v1.9.8\n\
Note: Objects have changed outside of Terraform\n\
  # aws_instance.web must be replaced\n\
  # google_storage_bucket.old will be destroyed\n\
Plan: 1 to add, 0 to change, 2 to destroy.\n\
aws_instance.web: Creation complete after 1m15s [id=i-123]\n\
│ Error: Error acquiring the state lock\n\
│   ID:        a1b2c3d4-e5f6-7890-abcd-ef1234567890\n";

        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        let mut buf = Vec::new();
        render_report(&report, false, &mut buf).expect("render report");
        let output = String::from_utf8(buf).expect("utf8 output");

        assert!(output.contains("Terraform Analytics:"));
        assert!(output.contains("+1 add, ~0 change, -2 destroy, +/-1 replace"));
        assert!(output.contains("[REPLACE] aws_instance.web"));
        assert!(output.contains("[DESTROY] google_storage_bucket.old"));
        assert!(output.contains("terraform force-unlock a1b2c3d4-e5f6-7890-abcd-ef1234567890"));
        assert!(output.contains("objects changed outside Terraform"));
        assert!(output.contains("1m15s"));
        assert_eq!(format_duration_secs(3661), "1h1m1s");
    }
}
