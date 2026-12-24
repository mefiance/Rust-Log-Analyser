use std::collections::{BTreeMap, BTreeSet};

use crate::rules::contains_ascii_ignore_case;
use crate::terraform::json::{
    extract_json_number_u64, extract_json_object, extract_json_raw_str, extract_json_u64,
};
use crate::terraform::model::{
    TerraformAnalytics, TerraformChangeCounts, TerraformProviderCount, TerraformResourceAction,
    TerraformResourceTiming,
};
use crate::terraform::parser::{
    LifecycleKind, ParsedTerraformLine, PlanAction, TerraformLineKind, extract_provider,
    extract_text_version, is_valid_resource_address, looks_like_lock_id,
};

const MAX_SLOWEST_RESOURCES: usize = 10;

const OP_INIT: u8 = 1;
const OP_REFRESH: u8 = 2;
const OP_VALIDATE: u8 = 3;
const OP_PLAN: u8 = 4;
const OP_APPLY: u8 = 5;
const OP_DESTROY: u8 = 6;

fn operation_name(rank: u8) -> Option<&'static str> {
    match rank {
        OP_INIT => Some("init"),
        OP_REFRESH => Some("refresh"),
        OP_VALIDATE => Some("validate"),
        OP_PLAN => Some("plan"),
        OP_APPLY => Some("apply"),
        OP_DESTROY => Some("destroy"),
        _ => None,
    }
}

#[derive(Default)]
pub struct TerraformAccumulator {
    operation_rank: u8,
    version: Option<String>,
    summary_plan_seen: bool,
    summary_to_add: usize,
    summary_to_change: usize,
    summary_to_destroy: usize,
    summary_to_import: usize,
    observed_plan_add: BTreeSet<String>,
    observed_plan_change: BTreeSet<String>,
    observed_plan_destroy: BTreeSet<String>,
    observed_plan_replace: BTreeSet<String>,
    observed_plan_import: BTreeSet<String>,
    added: usize,
    changed: usize,
    destroyed: usize,
    imported: usize,
    no_changes: bool,
    drift_detected: bool,
    state_lock_id_candidate: Option<String>,
    lock_info_seen: bool,
    destructive: BTreeMap<String, &'static str>,
    seen_resources: BTreeSet<String>,
    timings: BTreeMap<(String, String), u64>,
    completed_operations: usize,
    errored_resources: BTreeSet<String>,
}

impl TerraformAccumulator {
    pub fn ingest(&mut self, line: &ParsedTerraformLine<'_>) {
        match line.kind {
            TerraformLineKind::None => {}
            TerraformLineKind::Json {
                raw_trimmed,
                msg_type,
                diag_obj,
                hook_obj,
                change_obj,
            } => {
                self.ingest_json(raw_trimmed, msg_type, diag_obj, hook_obj, change_obj);
            }
            TerraformLineKind::TfLogErrorVertex { addr } => {
                self.record_resource(addr);
                self.errored_resources.insert(addr.to_owned());
            }
            TerraformLineKind::NoChanges => {
                self.no_changes = true;
                self.set_operation(OP_PLAN);
            }
            TerraformLineKind::PlanBanner(counts) => {
                self.summary_plan_seen = true;
                self.summary_to_add += counts.to_add;
                self.summary_to_change += counts.to_change;
                self.summary_to_destroy += counts.to_destroy;
                self.summary_to_import += counts.to_import;
                self.set_operation(OP_PLAN);
            }
            TerraformLineKind::ApplyBanner(counts) => {
                self.added += counts.added;
                self.changed += counts.changed;
                self.destroyed += counts.destroyed;
                self.imported += counts.imported;
                self.set_operation(OP_APPLY);
            }
            TerraformLineKind::DestroyBanner(destroyed) => {
                self.destroyed += destroyed;
                self.set_operation(OP_DESTROY);
            }
            TerraformLineKind::PlanAction { addr, action } => {
                self.set_operation(OP_PLAN);
                self.record_resource(addr);
                match action {
                    PlanAction::Create => {
                        self.observed_plan_add.insert(addr.to_owned());
                    }
                    PlanAction::Update => {
                        self.observed_plan_change.insert(addr.to_owned());
                    }
                    PlanAction::Destroy => {
                        self.observed_plan_destroy.insert(addr.to_owned());
                        self.record_destructive(addr, "destroy");
                    }
                    PlanAction::Replace => {
                        self.observed_plan_replace.insert(addr.to_owned());
                        self.record_destructive(addr, "replace");
                    }
                    PlanAction::Import => {
                        self.observed_plan_import.insert(addr.to_owned());
                    }
                    PlanAction::Read => {}
                }
            }
            TerraformLineKind::Lifecycle(lifecycle) => {
                self.record_resource(lifecycle.addr);
                match lifecycle.kind {
                    LifecycleKind::Refresh => {
                        self.set_operation(OP_REFRESH);
                    }
                    LifecycleKind::ReadStart => {}
                    LifecycleKind::ReadComplete(secs) => {
                        self.completed_operations += 1;
                        self.record_timing(lifecycle.addr, "read", secs);
                    }
                    LifecycleKind::CreateStart | LifecycleKind::ModifyStart => {
                        self.set_operation(OP_APPLY);
                    }
                    LifecycleKind::DestroyStart => {
                        self.set_operation(OP_APPLY);
                        self.record_destructive(lifecycle.addr, "destroy");
                    }
                    LifecycleKind::CreateComplete(secs) => {
                        self.set_operation(OP_APPLY);
                        self.completed_operations += 1;
                        self.record_timing(lifecycle.addr, "create", secs);
                    }
                    LifecycleKind::ModifyComplete(secs) => {
                        self.set_operation(OP_APPLY);
                        self.completed_operations += 1;
                        self.record_timing(lifecycle.addr, "update", secs);
                    }
                    LifecycleKind::DestroyComplete(secs) => {
                        self.set_operation(OP_APPLY);
                        self.completed_operations += 1;
                        self.record_destructive(lifecycle.addr, "destroy");
                        self.record_timing(lifecycle.addr, "destroy", secs);
                    }
                }
            }
            TerraformLineKind::Text { inner } => {
                self.ingest_text_metadata(inner);
            }
        }
    }

    fn ingest_text_metadata(&mut self, inner: &str) {
        if self.version.is_none()
            && let Some(ver) = extract_text_version(inner)
        {
            self.version = Some(ver);
        }

        if contains_ascii_ignore_case(inner.as_bytes(), b"error acquiring the state lock")
            || contains_ascii_ignore_case(inner.as_bytes(), b"error locking state")
            || inner.starts_with("Lock Info:")
        {
            self.lock_info_seen = true;
        }
        if self.state_lock_id_candidate.is_none()
            && let Some(rest) = inner.strip_prefix("ID:")
        {
            let candidate = rest.trim();
            if looks_like_lock_id(candidate) {
                self.state_lock_id_candidate = Some(candidate.to_owned());
            }
        }

        if contains_ascii_ignore_case(
            inner.as_bytes(),
            b"objects have changed outside of terraform",
        ) || contains_ascii_ignore_case(
            inner.as_bytes(),
            b"objects have changed outside of opentofu",
        ) {
            self.drift_detected = true;
        }

        if contains_ascii_ignore_case(inner.as_bytes(), b"initializing the backend")
            || contains_ascii_ignore_case(inner.as_bytes(), b"initializing provider plugins")
            || contains_ascii_ignore_case(inner.as_bytes(), b"has been successfully initialized")
        {
            self.set_operation(OP_INIT);
        } else if contains_ascii_ignore_case(inner.as_bytes(), b"the configuration is valid") {
            self.set_operation(OP_VALIDATE);
        }
    }

    fn ingest_json(
        &mut self,
        line: &str,
        msg_type: Option<&str>,
        diag_obj: Option<&str>,
        hook_obj: Option<&str>,
        change_obj: Option<&str>,
    ) {
        let Some(msg_type) = msg_type else {
            return;
        };

        match msg_type {
            "version" if self.version.is_none() => {
                if let Some(ver) = extract_json_raw_str(line, "terraform") {
                    self.version = Some(ver.to_owned());
                } else if let Some(ver) = extract_json_raw_str(line, "tofu") {
                    self.version = Some(format!("OpenTofu {ver}"));
                }
            }
            "change_summary" => {
                let Some(changes) = extract_json_object(line, "changes") else {
                    return;
                };
                let add = extract_json_u64(changes, "add").unwrap_or(0) as usize;
                let change = extract_json_u64(changes, "change").unwrap_or(0) as usize;
                let remove = extract_json_u64(changes, "remove").unwrap_or(0) as usize;
                let import = extract_json_u64(changes, "import").unwrap_or(0) as usize;
                let op = extract_json_raw_str(changes, "operation").unwrap_or("");
                match op {
                    "plan" => {
                        self.set_operation(OP_PLAN);
                        self.summary_plan_seen = true;
                        self.summary_to_add += add;
                        self.summary_to_change += change;
                        self.summary_to_destroy += remove;
                        self.summary_to_import += import;
                        if add == 0 && change == 0 && remove == 0 && import == 0 {
                            self.no_changes = true;
                        }
                    }
                    "destroy" => {
                        self.set_operation(OP_DESTROY);
                        self.added += add;
                        self.changed += change;
                        self.destroyed += remove;
                        self.imported += import;
                    }
                    _ => {
                        self.set_operation(OP_APPLY);
                        self.added += add;
                        self.changed += change;
                        self.destroyed += remove;
                        self.imported += import;
                    }
                }
            }
            "planned_change" => {
                self.set_operation(OP_PLAN);
                let Some(change) = change_obj else {
                    return;
                };
                let action = extract_json_raw_str(change, "action").unwrap_or("");
                if let Some(res) = extract_json_object(change, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                    match action {
                        "create" => {
                            self.observed_plan_add.insert(addr.to_owned());
                        }
                        "update" => {
                            self.observed_plan_change.insert(addr.to_owned());
                        }
                        "delete" | "remove" => {
                            self.observed_plan_destroy.insert(addr.to_owned());
                            self.record_destructive(addr, "destroy");
                        }
                        "replace" | "create-then-delete" | "delete-then-create" => {
                            self.observed_plan_replace.insert(addr.to_owned());
                            self.record_destructive(addr, "replace");
                        }
                        "import" => {
                            self.observed_plan_import.insert(addr.to_owned());
                        }
                        _ => {}
                    }
                }
            }
            "resource_drift" => {
                self.drift_detected = true;
                if let Some(change) = change_obj
                    && let Some(res) = extract_json_object(change, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                }
            }
            "apply_start" => {
                self.set_operation(OP_APPLY);
                if let Some(hook) = hook_obj
                    && let Some(res) = extract_json_object(hook, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                    if extract_json_raw_str(hook, "action") == Some("delete") {
                        self.record_destructive(addr, "destroy");
                    }
                }
            }
            "refresh_start" => {
                self.set_operation(OP_REFRESH);
                if let Some(hook) = hook_obj
                    && let Some(res) = extract_json_object(hook, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                }
            }
            "apply_complete" | "refresh_complete" => {
                if msg_type == "apply_complete" {
                    self.set_operation(OP_APPLY);
                } else {
                    self.set_operation(OP_REFRESH);
                }
                if let Some(hook) = hook_obj {
                    self.completed_operations += 1;
                    let action = extract_json_raw_str(hook, "action").unwrap_or(
                        if msg_type == "refresh_complete" {
                            "refresh"
                        } else {
                            "apply"
                        },
                    );
                    let secs = extract_json_number_u64(hook, "elapsed_seconds").unwrap_or(0);
                    if let Some(res) = extract_json_object(hook, "resource")
                        && let Some(addr) = extract_json_raw_str(res, "addr")
                    {
                        self.record_resource(addr);
                        if action == "delete" || action == "remove" {
                            self.record_destructive(addr, "destroy");
                        }
                        self.record_timing(addr, action, secs);
                    }
                }
            }
            "apply_errored" => {
                self.set_operation(OP_APPLY);
                if let Some(hook) = hook_obj
                    && let Some(res) = extract_json_object(hook, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                    self.errored_resources.insert(addr.to_owned());
                }
            }
            "diagnostic" => {
                if let Some(diag) = diag_obj {
                    let sev = extract_json_raw_str(diag, "severity").unwrap_or("");
                    if let Some(addr) = extract_json_raw_str(diag, "address") {
                        self.record_resource(addr);
                        if sev.eq_ignore_ascii_case("error") {
                            self.errored_resources.insert(addr.to_owned());
                        }
                    }
                    if let Some(summary) = extract_json_raw_str(diag, "summary")
                        && contains_ascii_ignore_case(
                            summary.as_bytes(),
                            b"error acquiring the state lock",
                        )
                    {
                        self.lock_info_seen = true;
                    }
                }
            }
            _ => {}
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.operation_rank = self.operation_rank.max(other.operation_rank);
        if self.version.is_none() {
            self.version = other.version;
        }
        self.summary_plan_seen |= other.summary_plan_seen;
        self.summary_to_add += other.summary_to_add;
        self.summary_to_change += other.summary_to_change;
        self.summary_to_destroy += other.summary_to_destroy;
        self.summary_to_import += other.summary_to_import;
        self.observed_plan_add.extend(other.observed_plan_add);
        self.observed_plan_change.extend(other.observed_plan_change);
        self.observed_plan_destroy
            .extend(other.observed_plan_destroy);
        self.observed_plan_replace
            .extend(other.observed_plan_replace);
        self.observed_plan_import.extend(other.observed_plan_import);
        self.added += other.added;
        self.changed += other.changed;
        self.destroyed += other.destroyed;
        self.imported += other.imported;
        self.no_changes |= other.no_changes;
        self.drift_detected |= other.drift_detected;
        if self.state_lock_id_candidate.is_none() {
            self.state_lock_id_candidate = other.state_lock_id_candidate;
        }
        self.lock_info_seen |= other.lock_info_seen;
        for (addr, action) in other.destructive {
            self.insert_destructive(addr, action);
        }
        self.seen_resources.extend(other.seen_resources);
        for (key, secs) in other.timings {
            let entry = self.timings.entry(key).or_insert(secs);
            *entry = (*entry).max(secs);
        }
        self.completed_operations += other.completed_operations;
        self.errored_resources.extend(other.errored_resources);
    }

    pub fn finalize(self, has_state_lock_finding: bool) -> Option<TerraformAnalytics> {
        let state_lock_id = if has_state_lock_finding || self.lock_info_seen {
            self.state_lock_id_candidate
        } else {
            None
        };

        let to_add = if self.summary_plan_seen {
            self.summary_to_add
        } else {
            self.observed_plan_add.len()
        };
        let to_change = if self.summary_plan_seen {
            self.summary_to_change
        } else {
            self.observed_plan_change.len()
        };
        let to_destroy = if self.summary_plan_seen {
            self.summary_to_destroy
        } else {
            self.observed_plan_destroy.len()
        };
        let to_import = if self.summary_plan_seen {
            self.summary_to_import
        } else {
            self.observed_plan_import.len()
        };
        let to_replace = self.observed_plan_replace.len();

        let has_signal = self.operation_rank > 0
            || self.version.is_some()
            || self.summary_plan_seen
            || !self.observed_plan_add.is_empty()
            || !self.observed_plan_change.is_empty()
            || !self.observed_plan_destroy.is_empty()
            || !self.observed_plan_replace.is_empty()
            || !self.observed_plan_import.is_empty()
            || self.added > 0
            || self.changed > 0
            || self.destroyed > 0
            || self.imported > 0
            || self.no_changes
            || self.drift_detected
            || state_lock_id.is_some()
            || !self.destructive.is_empty()
            || !self.seen_resources.is_empty()
            || !self.timings.is_empty()
            || self.completed_operations > 0
            || !self.errored_resources.is_empty();

        if !has_signal {
            return None;
        }

        let mut destructive_resources: Vec<TerraformResourceAction> = self
            .destructive
            .into_iter()
            .map(|(address, action)| TerraformResourceAction {
                address,
                action: action.to_owned(),
            })
            .collect();
        destructive_resources.sort_by(|a, b| {
            let rank = |act: &str| if act == "replace" { 0u8 } else { 1u8 };
            rank(&a.action)
                .cmp(&rank(&b.action))
                .then_with(|| a.address.cmp(&b.address))
        });

        let mut provider_counts: BTreeMap<String, usize> = BTreeMap::new();
        for addr in &self.seen_resources {
            if let Some(provider) = extract_provider(addr) {
                *provider_counts.entry(provider.to_owned()).or_insert(0) += 1;
            }
        }
        let mut provider_breakdown: Vec<TerraformProviderCount> = provider_counts
            .into_iter()
            .map(|(provider, resource_count)| TerraformProviderCount {
                provider,
                resource_count,
            })
            .collect();
        provider_breakdown.sort_by(|a, b| {
            b.resource_count
                .cmp(&a.resource_count)
                .then_with(|| a.provider.cmp(&b.provider))
        });

        let mut slowest_resources: Vec<TerraformResourceTiming> = self
            .timings
            .into_iter()
            .map(
                |((address, action), duration_secs)| TerraformResourceTiming {
                    address,
                    action,
                    duration_secs,
                },
            )
            .collect();
        slowest_resources.sort_by(|a, b| {
            b.duration_secs
                .cmp(&a.duration_secs)
                .then_with(|| a.address.cmp(&b.address))
                .then_with(|| a.action.cmp(&b.action))
        });
        slowest_resources.truncate(MAX_SLOWEST_RESOURCES);

        let errored_resources: Vec<String> = self.errored_resources.into_iter().collect();

        Some(TerraformAnalytics {
            operation: operation_name(self.operation_rank).map(str::to_owned),
            version: self.version,
            changes: TerraformChangeCounts {
                to_add,
                to_change,
                to_destroy,
                to_replace,
                to_import,
                added: self.added,
                changed: self.changed,
                destroyed: self.destroyed,
                imported: self.imported,
            },
            no_changes: self.no_changes,
            drift_detected: self.drift_detected,
            state_lock_id,
            destructive_resources,
            provider_breakdown,
            slowest_resources,
            completed_operations: self.completed_operations,
            errored_resources,
        })
    }

    fn set_operation(&mut self, rank: u8) {
        self.operation_rank = self.operation_rank.max(rank);
    }

    fn record_resource(&mut self, addr: &str) {
        if is_valid_resource_address(addr) {
            self.seen_resources.insert(addr.to_owned());
        }
    }

    fn record_destructive(&mut self, addr: &str, action: &'static str) {
        if is_valid_resource_address(addr) {
            self.insert_destructive(addr.to_owned(), action);
        }
    }

    fn insert_destructive(&mut self, addr: String, action: &'static str) {
        match self.destructive.get_mut(&addr) {
            Some(existing) => {
                if action == "replace" {
                    *existing = "replace";
                }
            }
            None => {
                self.destructive.insert(addr, action);
            }
        }
    }

    fn record_timing(&mut self, addr: &str, action: &str, secs: u64) {
        if !is_valid_resource_address(addr) {
            return;
        }
        let key = (addr.to_owned(), action.to_owned());
        let entry = self.timings.entry(key).or_insert(secs);
        *entry = (*entry).max(secs);
    }
}

#[cfg(test)]
mod tests {
    use super::TerraformAccumulator;
    use crate::source::Severity;
    use crate::terraform::parser::parse_line_detailed;
    use crate::terraform::rules::rules;

    #[test]
    fn box_drawing_diagnostics_and_lock_id_parse_cleanly() {
        let sample = [
            "╷",
            "│ Error: Error acquiring the state lock",
            "│ ",
            "│ Error message: ConditionalCheckFailedException: Item exists",
            "│ Lock Info:",
            "│   ID:        a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            "│   Path:      my-bucket/prod.tfstate",
            "│   Operation: OperationTypeApply",
            "│   with aws_instance.web,",
            "│   on main.tf line 42, in resource \"aws_instance\" \"web\":",
            "│   42:   ami = \"ami-123456\"",
            "╵",
        ];

        let mut acc = TerraformAccumulator::default();
        let mut saw_lock_error = false;
        for line in sample {
            let detailed = parse_line_detailed(line);
            let parsed = detailed.parsed;
            if line.contains("Error acquiring") {
                assert_eq!(parsed.severity, Severity::Error);
                assert!(
                    rules()
                        .match_error(parsed.raw)
                        .is_some_and(|r| r.id == "tf_state_lock")
                );
                saw_lock_error = true;
            } else if line.contains("Lock Info:")
                || line.contains("ID:")
                || line.contains("on main.tf line 42")
                || line.contains("42:   ami")
                || line.contains("with aws_instance.web,")
                || line == "╷"
                || line == "╵"
            {
                assert_eq!(parsed.severity, Severity::Debug, "line: {line}");
            }
            acc.ingest(&detailed);
        }

        let analytics = acc.finalize(saw_lock_error).expect("analytics present");
        assert_eq!(
            analytics.state_lock_id.as_deref(),
            Some("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        );
    }

    #[test]
    fn cli_plan_apply_and_opentofu_analytics_extract_correctly() {
        let lines = [
            "OpenTofu v1.8.2",
            "Note: Objects have changed outside of OpenTofu",
            "  # aws_s3_bucket.logs will be created",
            "  # module.network.aws_subnet.private[0] must be replaced",
            "  # google_compute_instance.old will be destroyed",
            "  # random_id.suffix will be updated in-place",
            "Plan: 2 to add, 1 to change, 2 to destroy.",
            "aws_s3_bucket.logs: Creation complete after 14s [id=logs]",
            "module.network.aws_subnet.private[0]: Destruction complete after 1m30s",
            "google_compute_instance.old: Destruction complete after 2m5s",
            "Apply complete! Resources: 2 added, 1 changed, 2 destroyed.",
        ];

        let mut acc = TerraformAccumulator::default();
        for line in lines {
            acc.ingest(&parse_line_detailed(line));
        }

        let a = acc.finalize(false).expect("analytics present");
        assert_eq!(a.version.as_deref(), Some("OpenTofu 1.8.2"));
        assert_eq!(a.operation.as_deref(), Some("apply"));
        assert!(a.drift_detected);
        assert_eq!(a.changes.to_add, 2);
        assert_eq!(a.changes.to_change, 1);
        assert_eq!(a.changes.to_destroy, 2);
        assert_eq!(a.changes.to_replace, 1);
        assert_eq!(a.changes.added, 2);
        assert_eq!(a.changes.changed, 1);
        assert_eq!(a.changes.destroyed, 2);
        assert_eq!(a.completed_operations, 3);
        assert_eq!(a.destructive_resources.len(), 2);
        assert_eq!(a.destructive_resources[0].action, "replace");
        assert_eq!(
            a.destructive_resources[0].address,
            "module.network.aws_subnet.private[0]"
        );
        assert_eq!(a.destructive_resources[1].action, "destroy");
        assert_eq!(
            a.destructive_resources[1].address,
            "google_compute_instance.old"
        );
        assert_eq!(a.slowest_resources[0].duration_secs, 125);
        assert_eq!(a.provider_breakdown[0].provider, "aws");
        assert_eq!(a.provider_breakdown[0].resource_count, 2);
    }

    #[test]
    fn json_ndjson_stream_parses_events_errors_and_timings() {
        let lines = [
            r#"{"@level":"info","@message":"Terraform 1.9.8","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:00Z","terraform":"1.9.8","type":"version"}"#,
            r#"{"@level":"info","@message":"aws_db_instance.main: Plan to replace","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:01Z","change":{"resource":{"addr":"aws_db_instance.main"},"action":"replace"},"type":"planned_change"}"#,
            r#"{"@level":"info","@message":"Plan: 1 to add, 0 to change, 1 to destroy.","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:02Z","changes":{"add":1,"change":0,"remove":1,"import":0,"operation":"plan"},"type":"change_summary"}"#,
            r#"{"@level":"info","@message":"aws_vpc.main: Still creating...","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:10Z","hook":{"resource":{"addr":"aws_vpc.main"},"elapsed_seconds":10},"type":"apply_progress"}"#,
            r#"{"@level":"info","@message":"aws_vpc.main: Creation complete after 45s","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:45Z","hook":{"resource":{"addr":"aws_vpc.main"},"action":"create","elapsed_seconds":45},"type":"apply_complete"}"#,
            r#"{"@level":"error","@message":"aws_db_instance.main: Errored","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:50Z","hook":{"resource":{"addr":"aws_db_instance.main"},"action":"replace"},"type":"apply_errored"}"#,
            r#"{"@level":"error","@message":"Error: AccessDenied","@module":"terraform.ui","@timestamp":"2026-12-24T10:00:51Z","diagnostic":{"severity":"error","summary":"AccessDenied: User \"dev\" cannot modify DB","address":"aws_db_instance.main"},"type":"diagnostic"}"#,
        ];

        let mut acc = TerraformAccumulator::default();
        for line in lines {
            let detailed = parse_line_detailed(line);
            let parsed = detailed.parsed;
            if line.contains("\"apply_progress\"") {
                assert_eq!(parsed.severity, Severity::Debug);
            }
            if line.contains("\"diagnostic\"") {
                assert_eq!(parsed.severity, Severity::Error);
                assert_eq!(parsed.component, Some("aws_db_instance.main"));
            }
            acc.ingest(&detailed);
        }

        let a = acc.finalize(false).expect("analytics present");
        assert_eq!(a.version.as_deref(), Some("1.9.8"));
        assert_eq!(a.changes.to_add, 1);
        assert_eq!(a.changes.to_destroy, 1);
        assert_eq!(a.changes.to_replace, 1);
        assert_eq!(a.completed_operations, 1);
        assert_eq!(a.slowest_resources[0].address, "aws_vpc.main");
        assert_eq!(a.slowest_resources[0].duration_secs, 45);
        assert_eq!(a.errored_resources, vec!["aws_db_instance.main".to_owned()]);
    }

    #[test]
    fn tf_log_lines_extract_timestamp_level_and_error_vertex() {
        let line = r#"2026-12-24T10:00:00.123Z [ERROR] vertex "aws_instance.api" error: RequestLimitExceeded"#;
        let detailed = parse_line_detailed(line);
        let parsed = detailed.parsed;
        assert_eq!(parsed.timestamp, Some("2026-12-24T10:00:00.123Z"));
        assert_eq!(parsed.severity, Severity::Error);
        assert_eq!(parsed.component, Some("aws_instance.api"));

        let mut acc = TerraformAccumulator::default();
        acc.ingest(&detailed);
        let a = acc.finalize(false).expect("analytics present");
        assert_eq!(a.errored_resources, vec!["aws_instance.api".to_owned()]);
    }

    #[test]
    fn merge_is_deterministic_across_chunk_splits() {
        let mut left = TerraformAccumulator::default();
        left.ingest(&parse_line_detailed(
            "  # aws_instance.web will be destroyed",
        ));
        left.ingest(&parse_line_detailed(
            "aws_instance.web: Destruction complete after 10s",
        ));

        let mut right = TerraformAccumulator::default();
        right.ingest(&parse_line_detailed(
            "  # aws_instance.web must be replaced",
        ));
        right.ingest(&parse_line_detailed(
            "aws_instance.web: Destruction complete after 25s",
        ));

        let mut forward = left;
        forward.merge(right);
        let fa = forward.finalize(false).expect("merged analytics");
        assert_eq!(fa.destructive_resources.len(), 1);
        assert_eq!(fa.destructive_resources[0].action, "replace");
        assert_eq!(fa.slowest_resources[0].duration_secs, 25);
        assert_eq!(fa.completed_operations, 2);
    }
}
