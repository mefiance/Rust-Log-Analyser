use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::helm::{HelmAccumulator, HelmAnalytics, ParsedHelmLine};
use crate::rules::{ErrorRule, RuleSet, normalize_fingerprint, truncate_sample};
use crate::source::{HealthStatus, LogSource, ParsedLine, Severity};
use crate::terraform::{ParsedTerraformLine, TerraformAccumulator, TerraformAnalytics};

const SAMPLE_MAX_BYTES: usize = 200;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogReport {
    pub schema_version: u32,
    pub source: LogSource,
    pub health: HealthStatus,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub stats: ReportStats,
    pub findings: Vec<Finding>,
    pub unknown_errors: Vec<UnknownErrorGroup>,
    pub main_events: Vec<MainEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terraform: Option<TerraformAnalytics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helm: Option<HelmAnalytics>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportStats {
    pub total_lines: usize,
    pub non_empty_lines: usize,
    pub error_lines: usize,
    pub warning_lines: usize,
    pub info_lines: usize,
    pub collapsed_noise_lines: usize,
    pub bytes_processed: usize,
    pub threads_used: usize,
    pub elapsed_ms: f64,
    pub throughput_mb_s: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    pub common_fix: String,
    pub count: usize,
    pub components: Vec<String>,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub sample_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownErrorGroup {
    pub severity: Severity,
    pub count: usize,
    pub fingerprint: String,
    pub components: Vec<String>,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub sample_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainEvent {
    pub category: String,
    pub summary: String,
    pub component: Option<String>,
    pub count: usize,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub sample_line: Option<String>,
}

#[derive(Default)]
pub enum DomainAccumulator {
    #[default]
    None,
    Terraform(Box<TerraformAccumulator>),
    Helm(Box<HelmAccumulator>),
}

impl DomainAccumulator {
    pub fn for_source(source: LogSource) -> Self {
        match source {
            LogSource::Terraform => Self::Terraform(Box::default()),
            LogSource::Helm => Self::Helm(Box::default()),
            _ => Self::None,
        }
    }

    fn merge(&mut self, other: Self) {
        match (self, other) {
            (Self::Terraform(existing), Self::Terraform(incoming)) => existing.merge(*incoming),
            (Self::Helm(existing), Self::Helm(incoming)) => existing.merge(*incoming),
            (slot @ Self::None, incoming) => *slot = incoming,
            (_, Self::None) => {}
            _ => {}
        }
    }

    fn finalize(
        self,
        has_state_lock_finding: bool,
    ) -> (Option<TerraformAnalytics>, Option<HelmAnalytics>) {
        match self {
            Self::Terraform(acc) => (acc.finalize(has_state_lock_finding), None),
            Self::Helm(acc) => (None, acc.finalize()),
            Self::None => (None, None),
        }
    }
}

#[derive(Default)]
pub struct ChunkAccumulator {
    total_lines: usize,
    non_empty_lines: usize,
    error_lines: usize,
    warning_lines: usize,
    info_lines: usize,
    collapsed_noise_lines: usize,
    findings: HashMap<&'static str, FindingBuilder>,
    unknown_errors: HashMap<String, UnknownErrorBuilder>,
    events: HashMap<String, EventBuilder>,
    domain: DomainAccumulator,
}

struct FindingBuilder {
    rule: &'static ErrorRule,
    effective_severity: Severity,
    count: usize,
    components: Vec<String>,
    first_timestamp: Option<String>,
    last_timestamp: Option<String>,
    sample_line: String,
}

struct UnknownErrorBuilder {
    severity: Severity,
    count: usize,
    fingerprint: String,
    components: Vec<String>,
    first_timestamp: Option<String>,
    last_timestamp: Option<String>,
    sample_line: String,
}

struct EventBuilder {
    category: String,
    summary: String,
    component: Option<String>,
    count: usize,
    first_timestamp: Option<String>,
    last_timestamp: Option<String>,
    sample_line: Option<String>,
}

pub struct FinalizeMeta {
    pub source: LogSource,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub bytes_processed: usize,
    pub threads_used: usize,
    pub elapsed_ms: f64,
    pub max_events: usize,
}

impl ChunkAccumulator {
    pub fn for_source(source: LogSource) -> Self {
        Self {
            domain: DomainAccumulator::for_source(source),
            ..Self::default()
        }
    }

    pub fn ingest_terraform(&mut self, line: &ParsedTerraformLine<'_>) {
        match &mut self.domain {
            DomainAccumulator::Terraform(acc) => acc.ingest(line),
            DomainAccumulator::None => {
                let mut acc = Box::new(TerraformAccumulator::default());
                acc.ingest(line);
                self.domain = DomainAccumulator::Terraform(acc);
            }
            DomainAccumulator::Helm(_) => {}
        }
    }

    pub fn ingest_helm(&mut self, line: &ParsedHelmLine<'_>) {
        match &mut self.domain {
            DomainAccumulator::Helm(acc) => acc.ingest(line),
            DomainAccumulator::None => {
                let mut acc = Box::new(HelmAccumulator::default());
                acc.ingest(line);
                self.domain = DomainAccumulator::Helm(acc);
            }
            DomainAccumulator::Terraform(_) => {}
        }
    }

    pub fn ingest(&mut self, parsed: ParsedLine<'_>, rules: &RuleSet) {
        self.total_lines += 1;
        if parsed.raw.trim().is_empty() {
            return;
        }
        self.non_empty_lines += 1;

        if let Some(rule) = rules.match_error(parsed.raw) {
            let effective_severity = rule.severity.max(parsed.severity);
            self.record_severity_count(effective_severity);

            let entry = self
                .findings
                .entry(rule.id)
                .or_insert_with(|| FindingBuilder {
                    rule,
                    effective_severity,
                    count: 0,
                    components: Vec::new(),
                    first_timestamp: None,
                    last_timestamp: None,
                    sample_line: truncate_sample(parsed.raw.trim(), SAMPLE_MAX_BYTES),
                });
            entry.effective_severity = entry.effective_severity.max(effective_severity);
            entry.count += 1;
            push_unique_component(&mut entry.components, parsed.component);
            update_timestamps(
                &mut entry.first_timestamp,
                &mut entry.last_timestamp,
                parsed.timestamp,
            );
            return;
        }

        self.record_severity_count(parsed.severity);

        if parsed.severity >= Severity::Warning {
            let fp = normalize_fingerprint(parsed.message);
            let key = if fp.is_empty() {
                normalize_fingerprint(parsed.raw)
            } else {
                fp
            };
            if key.is_empty() {
                return;
            }
            let entry =
                self.unknown_errors
                    .entry(key.clone())
                    .or_insert_with(|| UnknownErrorBuilder {
                        severity: parsed.severity,
                        count: 0,
                        fingerprint: key,
                        components: Vec::new(),
                        first_timestamp: None,
                        last_timestamp: None,
                        sample_line: truncate_sample(parsed.raw.trim(), SAMPLE_MAX_BYTES),
                    });
            entry.severity = entry.severity.max(parsed.severity);
            entry.count += 1;
            push_unique_component(&mut entry.components, parsed.component);
            update_timestamps(
                &mut entry.first_timestamp,
                &mut entry.last_timestamp,
                parsed.timestamp,
            );
            return;
        }

        if let Some(event_rule) = rules.match_event(parsed.raw) {
            if event_rule.is_noise {
                self.collapsed_noise_lines += 1;
                return;
            }
            let key = match parsed.component {
                Some(comp) => format!("{}:{comp}", event_rule.id),
                None => event_rule.id.to_owned(),
            };
            let entry = self.events.entry(key).or_insert_with(|| EventBuilder {
                category: event_rule.category.to_owned(),
                summary: event_rule.summary.to_owned(),
                component: parsed.component.map(str::to_owned),
                count: 0,
                first_timestamp: None,
                last_timestamp: None,
                sample_line: Some(truncate_sample(parsed.message.trim(), 120)),
            });
            entry.count += 1;
            update_timestamps(
                &mut entry.first_timestamp,
                &mut entry.last_timestamp,
                parsed.timestamp,
            );
            return;
        }

        if parsed.component == Some("commit") {
            let entry = self
                .events
                .entry("git_commit_entry".to_owned())
                .or_insert_with(|| EventBuilder {
                    category: "commit".to_owned(),
                    summary: "Commit recorded".to_owned(),
                    component: Some("commit".to_owned()),
                    count: 0,
                    first_timestamp: None,
                    last_timestamp: None,
                    sample_line: Some(truncate_sample(parsed.message.trim(), 120)),
                });
            entry.count += 1;
            update_timestamps(
                &mut entry.first_timestamp,
                &mut entry.last_timestamp,
                parsed.timestamp,
            );
            return;
        }

        self.collapsed_noise_lines += 1;
    }

    pub fn merge(&mut self, other: Self) {
        self.total_lines += other.total_lines;
        self.non_empty_lines += other.non_empty_lines;
        self.error_lines += other.error_lines;
        self.warning_lines += other.warning_lines;
        self.info_lines += other.info_lines;
        self.collapsed_noise_lines += other.collapsed_noise_lines;

        for (id, other_f) in other.findings {
            match self.findings.get_mut(id) {
                Some(existing) => {
                    existing.effective_severity =
                        existing.effective_severity.max(other_f.effective_severity);
                    existing.count += other_f.count;
                    for comp in other_f.components {
                        push_unique_component_owned(&mut existing.components, comp);
                    }
                    merge_timestamps(
                        &mut existing.first_timestamp,
                        &mut existing.last_timestamp,
                        other_f.first_timestamp,
                        other_f.last_timestamp,
                    );
                }
                None => {
                    self.findings.insert(id, other_f);
                }
            }
        }

        for (key, other_u) in other.unknown_errors {
            match self.unknown_errors.get_mut(&key) {
                Some(existing) => {
                    existing.severity = existing.severity.max(other_u.severity);
                    existing.count += other_u.count;
                    for comp in other_u.components {
                        push_unique_component_owned(&mut existing.components, comp);
                    }
                    merge_timestamps(
                        &mut existing.first_timestamp,
                        &mut existing.last_timestamp,
                        other_u.first_timestamp,
                        other_u.last_timestamp,
                    );
                }
                None => {
                    self.unknown_errors.insert(key, other_u);
                }
            }
        }

        for (key, other_e) in other.events {
            match self.events.get_mut(&key) {
                Some(existing) => {
                    existing.count += other_e.count;
                    merge_timestamps(
                        &mut existing.first_timestamp,
                        &mut existing.last_timestamp,
                        other_e.first_timestamp,
                        other_e.last_timestamp,
                    );
                }
                None => {
                    self.events.insert(key, other_e);
                }
            }
        }

        self.domain.merge(other.domain);
    }

    pub fn finalize(self, meta: FinalizeMeta) -> LogReport {
        let mut findings: Vec<Finding> = self
            .findings
            .into_values()
            .map(|f| {
                let mut components = f.components;
                components.sort();
                Finding {
                    id: f.rule.id.to_owned(),
                    severity: f.effective_severity,
                    title: f.rule.title.to_owned(),
                    explanation: f.rule.explanation.to_owned(),
                    common_fix: f.rule.common_fix.to_owned(),
                    count: f.count,
                    components,
                    first_timestamp: f.first_timestamp,
                    last_timestamp: f.last_timestamp,
                    sample_line: f.sample_line,
                }
            })
            .collect();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut unknown_errors: Vec<UnknownErrorGroup> = self
            .unknown_errors
            .into_values()
            .map(|u| {
                let mut components = u.components;
                components.sort();
                UnknownErrorGroup {
                    severity: u.severity,
                    count: u.count,
                    fingerprint: u.fingerprint,
                    components,
                    first_timestamp: u.first_timestamp,
                    last_timestamp: u.last_timestamp,
                    sample_line: u.sample_line,
                }
            })
            .collect();
        unknown_errors.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        let mut main_events: Vec<MainEvent> = self
            .events
            .into_values()
            .map(|e| MainEvent {
                category: e.category,
                summary: e.summary,
                component: e.component,
                count: e.count,
                first_timestamp: e.first_timestamp,
                last_timestamp: e.last_timestamp,
                sample_line: e.sample_line,
            })
            .collect();
        main_events.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.summary.cmp(&b.summary))
        });
        if main_events.len() > meta.max_events {
            main_events.truncate(meta.max_events);
        }

        let has_error_finding = findings.iter().any(|f| f.severity >= Severity::Error);
        let has_warn_finding = findings.iter().any(|f| f.severity == Severity::Warning);
        let has_state_lock = findings.iter().any(|f| f.id == "tf_state_lock");
        let (terraform, helm) = self.domain.finalize(has_state_lock);
        let detailed_plan_exit = meta.source == LogSource::Terraform
            && meta.exit_code == Some(2)
            && terraform
                .as_ref()
                .is_some_and(TerraformAnalytics::has_plan_changes);
        let non_zero_exit = meta.exit_code.is_some_and(|code| code != 0) && !detailed_plan_exit;

        let health = if has_error_finding || self.error_lines > 0 || non_zero_exit {
            HealthStatus::Broken
        } else if has_warn_finding || self.warning_lines > 0 {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        };

        let seconds = (meta.elapsed_ms / 1000.0).max(1e-9);
        let throughput_mb_s = (meta.bytes_processed as f64 / (1024.0 * 1024.0)) / seconds;

        LogReport {
            schema_version: 1,
            source: meta.source,
            health,
            command: meta.command,
            exit_code: meta.exit_code,
            stats: ReportStats {
                total_lines: self.total_lines,
                non_empty_lines: self.non_empty_lines,
                error_lines: self.error_lines,
                warning_lines: self.warning_lines,
                info_lines: self.info_lines,
                collapsed_noise_lines: self.collapsed_noise_lines,
                bytes_processed: meta.bytes_processed,
                threads_used: meta.threads_used,
                elapsed_ms: meta.elapsed_ms,
                throughput_mb_s,
            },
            findings,
            unknown_errors,
            main_events,
            terraform,
            helm,
        }
    }

    fn record_severity_count(&mut self, severity: Severity) {
        match severity {
            Severity::Critical | Severity::Error => self.error_lines += 1,
            Severity::Warning => self.warning_lines += 1,
            Severity::Info | Severity::Debug => self.info_lines += 1,
        }
    }
}

fn push_unique_component(components: &mut Vec<String>, component: Option<&str>) {
    let Some(comp) = component else {
        return;
    };
    if components.len() >= 8 || components.iter().any(|existing| existing == comp) {
        return;
    }
    components.push(comp.to_owned());
}

fn push_unique_component_owned(components: &mut Vec<String>, comp: String) {
    if components.len() >= 8 || components.iter().any(|existing| existing == &comp) {
        return;
    }
    components.push(comp);
}

fn update_timestamps(first: &mut Option<String>, last: &mut Option<String>, ts: Option<&str>) {
    let Some(ts) = ts else {
        return;
    };
    if first.is_none() {
        *first = Some(ts.to_owned());
    }
    *last = Some(ts.to_owned());
}

fn merge_timestamps(
    first: &mut Option<String>,
    last: &mut Option<String>,
    other_first: Option<String>,
    other_last: Option<String>,
) {
    if first.is_none() {
        *first = other_first;
    }
    if other_last.is_some() {
        *last = other_last;
    }
}
