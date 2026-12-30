use std::collections::{BTreeMap, BTreeSet};

use crate::helm::model::{HelmAnalytics, HelmHookEvent};
use crate::helm::parser::{HelmLineKind, HelmOp, ParsedHelmLine, ReleaseFieldKind, ResourceDelta};

fn op_rank(op: HelmOp) -> u8 {
    match op {
        HelmOp::Dependency => 1,
        HelmOp::Pull => 2,
        HelmOp::Lint => 3,
        HelmOp::Template => 4,
        HelmOp::Diff => 5,
        HelmOp::Sync => 6,
        HelmOp::Install => 7,
        HelmOp::Upgrade => 8,
        HelmOp::Uninstall => 9,
        HelmOp::Rollback => 10,
    }
}

fn operation_name(rank: u8) -> Option<&'static str> {
    match rank {
        1 => Some("dependency"),
        2 => Some("pull"),
        3 => Some("lint"),
        4 => Some("template"),
        5 => Some("diff"),
        6 => Some("sync"),
        7 => Some("install"),
        8 => Some("upgrade"),
        9 => Some("uninstall"),
        10 => Some("rollback"),
        _ => None,
    }
}

#[derive(Default)]
pub struct HelmAccumulator {
    operation_rank: u8,
    release: Option<String>,
    namespace: Option<String>,
    revision: Option<u32>,
    status: Option<String>,
    chart: Option<String>,
    chart_version: Option<String>,
    rolled_back: bool,
    atomic_rollback: bool,
    wait_timeout: Option<String>,
    resources_created: usize,
    resources_updated: usize,
    resources_deleted: usize,
    lint_charts: usize,
    lint_failed_charts: usize,
    hooks: BTreeMap<(String, String), &'static str>,
    failed_templates: BTreeSet<String>,
}

impl HelmAccumulator {
    pub fn ingest(&mut self, line: &ParsedHelmLine<'_>) {
        match line.kind {
            HelmLineKind::None => {}
            HelmLineKind::ReleaseField { field, value } => match field {
                ReleaseFieldKind::Name => {
                    if self.release.is_none() {
                        self.release = Some(value.to_owned());
                    }
                }
                ReleaseFieldKind::Namespace => {
                    if self.namespace.is_none() {
                        self.namespace = Some(value.to_owned());
                    }
                }
                ReleaseFieldKind::Status => {
                    self.status = Some(value.to_owned());
                }
                ReleaseFieldKind::Revision => {
                    if let Ok(rev) = value.parse::<u32>() {
                        self.revision = Some(self.revision.map_or(rev, |prev| prev.max(rev)));
                    }
                }
                ReleaseFieldKind::Chart => {
                    if self.chart.is_none() {
                        self.chart = Some(value.to_owned());
                    }
                }
            },
            HelmLineKind::ReleaseMessage {
                release,
                op,
                rolled_back,
                atomic,
            } => {
                self.set_operation(op);
                if self.release.is_none() {
                    self.release = Some(release.to_owned());
                }
                self.rolled_back |= rolled_back;
                self.atomic_rollback |= atomic;
            }
            HelmLineKind::DebugResourceDelta { delta } => match delta {
                ResourceDelta::Created(n) => self.resources_created += n,
                ResourceDelta::Updated(n) => self.resources_updated += n,
                ResourceDelta::Deleted(n) => self.resources_deleted += n,
            },
            HelmLineKind::DebugWaitTimeout { timeout } => {
                if self.wait_timeout.is_none() {
                    self.wait_timeout = Some(timeout.to_owned());
                }
            }
            HelmLineKind::DebugChartVersion { version } => {
                if self.chart_version.is_none() {
                    self.chart_version = Some(version.to_owned());
                }
            }
            HelmLineKind::HookEvent {
                phase,
                target,
                failed,
            } => {
                let status = if failed { "failed" } else { "executed" };
                self.insert_hook(phase.to_owned(), target.to_owned(), status);
            }
            HelmLineKind::LintSummary { linted, failed } => {
                self.set_operation(HelmOp::Lint);
                self.lint_charts += linted;
                self.lint_failed_charts += failed;
            }
            HelmLineKind::FailedTemplate { path } => {
                self.failed_templates.insert(path.to_owned());
            }
            HelmLineKind::HelmfileRelease {
                op,
                release,
                chart,
                namespace,
            } => {
                self.set_operation(op);
                if self.release.is_none() {
                    self.release = Some(release.to_owned());
                }
                if self.chart.is_none()
                    && let Some(c) = chart
                {
                    self.chart = Some(c.to_owned());
                }
                if self.namespace.is_none()
                    && let Some(ns) = namespace
                {
                    self.namespace = Some(ns.to_owned());
                }
            }
            HelmLineKind::OperationHint(op) => {
                self.set_operation(op);
                if op == HelmOp::Rollback {
                    self.rolled_back = true;
                }
            }
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.operation_rank = self.operation_rank.max(other.operation_rank);
        if self.release.is_none() {
            self.release = other.release;
        }
        if self.namespace.is_none() {
            self.namespace = other.namespace;
        }
        self.revision = match (self.revision, other.revision) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if other.status.is_some() {
            self.status = other.status;
        }
        if self.chart.is_none() {
            self.chart = other.chart;
        }
        if self.chart_version.is_none() {
            self.chart_version = other.chart_version;
        }
        self.rolled_back |= other.rolled_back;
        self.atomic_rollback |= other.atomic_rollback;
        if self.wait_timeout.is_none() {
            self.wait_timeout = other.wait_timeout;
        }
        self.resources_created += other.resources_created;
        self.resources_updated += other.resources_updated;
        self.resources_deleted += other.resources_deleted;
        self.lint_charts += other.lint_charts;
        self.lint_failed_charts += other.lint_failed_charts;
        for ((phase, target), status) in other.hooks {
            self.insert_hook(phase, target, status);
        }
        self.failed_templates.extend(other.failed_templates);
    }

    pub fn finalize(self) -> Option<HelmAnalytics> {
        let has_signal = self.operation_rank > 0
            || self.release.is_some()
            || self.namespace.is_some()
            || self.revision.is_some()
            || self.status.is_some()
            || self.chart.is_some()
            || self.chart_version.is_some()
            || self.rolled_back
            || self.atomic_rollback
            || self.wait_timeout.is_some()
            || self.resources_created > 0
            || self.resources_updated > 0
            || self.resources_deleted > 0
            || self.lint_charts > 0
            || self.lint_failed_charts > 0
            || !self.hooks.is_empty()
            || !self.failed_templates.is_empty();

        if !has_signal {
            return None;
        }

        let mut hooks: Vec<HelmHookEvent> = self
            .hooks
            .into_iter()
            .map(|((phase, target), status)| HelmHookEvent {
                phase,
                target,
                status: status.to_owned(),
            })
            .collect();
        hooks.sort_by(|a, b| {
            let rank = |s: &str| if s == "failed" { 0u8 } else { 1u8 };
            rank(&a.status)
                .cmp(&rank(&b.status))
                .then_with(|| a.phase.cmp(&b.phase))
                .then_with(|| a.target.cmp(&b.target))
        });

        Some(HelmAnalytics {
            operation: operation_name(self.operation_rank).map(str::to_owned),
            release: self.release,
            namespace: self.namespace,
            revision: self.revision,
            status: self.status,
            chart: self.chart,
            chart_version: self.chart_version,
            rolled_back: self.rolled_back,
            atomic_rollback: self.atomic_rollback,
            wait_timeout: self.wait_timeout,
            resources_created: self.resources_created,
            resources_updated: self.resources_updated,
            resources_deleted: self.resources_deleted,
            lint_charts: self.lint_charts,
            lint_failed_charts: self.lint_failed_charts,
            hooks,
            failed_templates: self.failed_templates.into_iter().collect(),
        })
    }

    fn set_operation(&mut self, op: HelmOp) {
        self.operation_rank = self.operation_rank.max(op_rank(op));
    }

    fn insert_hook(&mut self, phase: String, target: String, status: &'static str) {
        match self.hooks.get_mut(&(phase.clone(), target.clone())) {
            Some(existing) => {
                if status == "failed" {
                    *existing = "failed";
                }
            }
            None => {
                self.hooks.insert((phase, target), status);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HelmAccumulator;
    use crate::helm::parser::parse_line_detailed;
    use crate::helm::rules::rules;

    #[test]
    fn extracts_upgrade_debug_release_metadata_and_resources() {
        let lines = [
            "upgrade.go:144: [debug] Original chart version: \"2.4.1\"",
            "client.go:142: [debug] creating 3 resource(s)",
            "client.go:298: [debug] Patch Deployment \"api\" in namespace production",
            "hooks.go:167: [debug] executing 1 pre-upgrade hooks for my-api",
            "wait.go:99: [debug] beginning wait for 4 resources with timeout of 5m0s",
            "Release \"my-api\" has been upgraded. Happy Helming!",
            "NAME: my-api",
            "NAMESPACE: production",
            "STATUS: deployed",
            "REVISION: 7",
        ];

        let mut acc = HelmAccumulator::default();
        for line in lines {
            acc.ingest(&parse_line_detailed(line));
        }

        let a = acc.finalize().expect("helm analytics present");
        assert_eq!(a.operation.as_deref(), Some("upgrade"));
        assert_eq!(a.release.as_deref(), Some("my-api"));
        assert_eq!(a.namespace.as_deref(), Some("production"));
        assert_eq!(a.status.as_deref(), Some("deployed"));
        assert_eq!(a.revision, Some(7));
        assert_eq!(a.chart_version.as_deref(), Some("2.4.1"));
        assert_eq!(a.wait_timeout.as_deref(), Some("5m0s"));
        assert_eq!(a.resources_created, 3);
        assert_eq!(a.resources_updated, 1);
        assert_eq!(a.hooks.len(), 1);
        assert_eq!(a.hooks[0].phase, "pre-upgrade");
        assert_eq!(a.hooks[0].status, "executed");
    }

    #[test]
    fn extracts_failed_template_atomic_rollback_and_lint_counts() {
        let lines = [
            "[ERROR] templates/deployment.yaml: unable to parse YAML",
            "1 chart(s) linted, 1 chart(s) failed",
            "Error: UPGRADE FAILED: YAML parse error on api/templates/service.yaml: error converting YAML to JSON",
            "Error: release api failed, and has been rolled back due to atomic being set: timed out waiting for the condition",
        ];

        let mut acc = HelmAccumulator::default();
        for line in lines {
            let detailed = parse_line_detailed(line);
            if line.contains("atomic being set") {
                assert!(
                    rules()
                        .match_error(detailed.parsed.raw)
                        .is_some_and(|r| r.id == "helm_atomic_rollback")
                );
            }
            acc.ingest(&detailed);
        }

        let a = acc.finalize().expect("helm analytics present");
        assert!(a.rolled_back);
        assert!(a.atomic_rollback);
        assert_eq!(a.lint_charts, 1);
        assert_eq!(a.lint_failed_charts, 1);
        assert_eq!(
            a.failed_templates,
            vec![
                "api/templates/service.yaml".to_owned(),
                "templates/deployment.yaml".to_owned(),
            ]
        );
    }

    #[test]
    fn merge_is_deterministic_across_chunks() {
        let mut left = HelmAccumulator::default();
        left.ingest(&parse_line_detailed(
            "client.go:142: [debug] creating 2 resource(s)",
        ));
        left.ingest(&parse_line_detailed(
            "hooks.go:167: [debug] executing 1 pre-upgrade hooks for db-migrate",
        ));

        let mut right = HelmAccumulator::default();
        right.ingest(&parse_line_detailed(
            "client.go:142: [debug] creating 4 resource(s)",
        ));
        right.ingest(&parse_line_detailed(
            "Error: UPGRADE FAILED: failed pre-upgrade: job db-migrate failed",
        ));

        left.merge(right);
        let a = left.finalize().expect("merged helm analytics");
        assert_eq!(a.resources_created, 6);
        assert_eq!(a.hooks[0].status, "failed");
    }
}
