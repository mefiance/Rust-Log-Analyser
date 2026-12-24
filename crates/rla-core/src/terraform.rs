use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::rules::{
    ErrorRule, EventRule, RuleSet, contains_ascii_ignore_case, infer_severity_from_text,
};
use crate::source::{ParsedLine, Severity};

const MAX_SLOWEST_RESOURCES: usize = 10;

static TERRAFORM_RULES: OnceLock<RuleSet> = OnceLock::new();

static TERRAFORM_ERROR_RULES: &[ErrorRule] = &[
    ErrorRule {
        id: "tf_state_lock",
        severity: Severity::Critical,
        title: "Terraform state lock could not be acquired",
        explanation: "Another Terraform/OpenTofu run holds the backend state lock, or a crashed run left a stale lock behind.",
        common_fix: "Wait for any active CI/local run to finish. If confirmed stale, unlock with `terraform force-unlock <LOCK_ID>` (or `tofu force-unlock <LOCK_ID>`).",
        triggers: &[
            "error acquiring the state lock",
            "error locking state",
            "state blob is already locked",
            "lock already held",
            "conditionalcheckfailedexception",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_state_corrupt_or_mismatch",
        severity: Severity::Critical,
        title: "Terraform state could not be loaded or is incompatible",
        explanation: "The backend state file is unreadable, corrupted, mismatched with its digest, or written by a newer Terraform/OpenTofu version.",
        common_fix: "Verify backend access and state versioning, check the Terraform/OpenTofu CLI version matches the state, or restore a known-good state backup before running again.",
        triggers: &[
            "error loading state",
            "failed to load state",
            "state snapshot was created by terraform",
            "unsupported state file format",
            "state data in s3 does not have the expected content",
            "error refreshing state",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_plugin_crash",
        severity: Severity::Critical,
        title: "Terraform provider plugin crashed or stopped responding",
        explanation: "A provider binary panicked, exited unexpectedly, or dropped its gRPC connection while processing a plan or apply.",
        common_fix: "Inspect the provider stack trace (or re-run with `TF_LOG=DEBUG`), upgrade the provider in `required_providers`, and report the panic upstream if reproducible.",
        triggers: &[
            "the plugin encountered an error, and failed to respond",
            "plugin did not respond",
            "plugin crashed",
            "stack trace from the terraform-provider",
            "unexpected eof",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_provider_auth_failed",
        severity: Severity::Critical,
        title: "Cloud provider authentication failed or credentials expired",
        explanation: "Terraform could not locate valid AWS/GCP/Azure credentials or the active session token has expired.",
        common_fix: "Refresh credentials (e.g. `aws sso login`, `gcloud auth application-default login`, or `az login`) and verify `AWS_PROFILE` / service principal env vars.",
        triggers: &[
            "no valid credential sources",
            "expiredtoken",
            "invalidclienttokenid",
            "security token included in the request is invalid",
            "error configuring terraform aws provider",
            "unable to locate credentials",
            "could not find default credentials",
            "authorizationfailed",
            "error building azure",
            "failed to refresh cached credentials",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_access_denied",
        severity: Severity::Error,
        title: "Insufficient cloud IAM or API permissions (403 / AccessDenied)",
        explanation: "The authenticated principal lacks permission to read, create, update, or delete the target resource or state object.",
        common_fix: "Check the denied action and resource in the error message and grant the required IAM/RBAC role or policy to the Terraform execution role.",
        triggers: &[
            "accessdenied",
            "accessdeniedexception",
            "unauthorizedoperation",
            "is not authorized to perform",
            "error 403:",
            "403 forbidden",
            "status code: 403",
            "insufficient permissions",
            "permission denied",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_init_required",
        severity: Severity::Error,
        title: "Terraform initialization or provider lockfile update required",
        explanation: "Required providers, modules, or backend plugins are missing, uninitialized, or out of sync with `.terraform.lock.hcl`.",
        common_fix: "Run `terraform init` (or `terraform init -upgrade` / `terraform providers lock` when intentionally changing provider versions or platforms).",
        triggers: &[
            "inconsistent dependency lock file",
            "missing required provider",
            "required plugins are not installed",
            "module not installed",
            "backend initialization required",
            "could not load plugin",
            "plugin reinitialization required",
            "please run \"terraform init\"",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_provider_install_failed",
        severity: Severity::Error,
        title: "Failed to download or verify Terraform provider or module",
        explanation: "Terraform could not query the registry, download a module source, or verify provider package checksums.",
        common_fix: "Verify outbound network/registry access, module source URL/ref, version constraints, and `.terraform.lock.hcl` checksums.",
        triggers: &[
            "failed to query available provider packages",
            "failed to install provider",
            "error downloading module",
            "failed to retrieve available versions",
            "does not match any of the checksums recorded in the dependency lock file",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_hcl_syntax_or_config",
        severity: Severity::Error,
        title: "HCL syntax, variable, or resource configuration error",
        explanation: "Terraform rejected the configuration due to an invalid expression, missing/unsupported argument, undeclared reference, or bad variable value.",
        common_fix: "Run `terraform validate` and `terraform fmt -check`, inspect the referenced `.tf` file and line number, and fix the argument or variable definition.",
        triggers: &[
            "invalid expression",
            "argument or block definition required",
            "unsupported argument",
            "unsupported block type",
            "missing required argument",
            "reference to undeclared",
            "invalid count argument",
            "invalid for_each argument",
            "invalid function argument",
            "duplicate resource",
            "invalid value for variable",
            "inconsistent conditional result types",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_dependency_cycle",
        severity: Severity::Error,
        title: "Resource or module dependency cycle detected",
        explanation: "Two or more resources, modules, or locals reference each other in a loop, preventing Terraform from building a valid DAG.",
        common_fix: "Break the cycle in the listed resource chain by removing circular attribute/module references or extracting a shared resource/data source.",
        triggers: &["cycle:", "dependency cycle"],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_resource_already_exists",
        severity: Severity::Error,
        title: "Target cloud resource already exists (conflict / 409)",
        explanation: "Terraform tried to create a resource whose name or unique identifier already exists outside this state.",
        common_fix: "Import the existing resource (`terraform import <addr> <id>` or an `import {}` block), or choose a unique name.",
        triggers: &[
            "already exists",
            "alreadyexists",
            "entityalreadyexists",
            "bucketalreadyownedbyyou",
            "bucketalreadyexists",
            "resourceinuseexception",
            "name is already taken",
            "error 409:",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_resource_not_found",
        severity: Severity::Error,
        title: "Referenced cloud resource was not found (404)",
        explanation: "An upstream resource, bucket, subnet, AMI, or IAM entity referenced by configuration or state does not exist in the target account/region.",
        common_fix: "Verify the region, account ID, and referenced resource ID, or run `terraform refresh` / update stale state references.",
        triggers: &[
            "nosuchbucket",
            "nosuchentity",
            "invalidamiid",
            "invalidsubnetid",
            "error 404:",
            "status code: 404",
            "notfoundexception",
            "resource does not exist",
            "404 not found",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_quota_or_throttling",
        severity: Severity::Error,
        title: "Cloud API rate limit, throttling, or quota exceeded",
        explanation: "The cloud API throttled Terraform requests (429) or the account hit a service quota / instance capacity limit.",
        common_fix: "Lower concurrency with `-parallelism=<N>`, retry after backoff, request a quota increase, or pick another availability zone/instance type.",
        triggers: &[
            "throttlingexception",
            "throttling:",
            "rateexceeded",
            "requestlimitexceeded",
            "too many requests",
            "quota exceeded",
            "limitexceeded",
            "insufficientinstancecapacity",
            "vcpulimitexceeded",
            "error 429:",
            "status code: 429",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_timeout",
        severity: Severity::Error,
        title: "Terraform operation or cloud waiter timed out",
        explanation: "A resource creation, update, deletion, or API call did not reach the expected state before its timeout expired.",
        common_fix: "Check the resource status in the cloud console for stalled provisioning/network rules, fix the underlying blocker, and increase `timeouts {}` if legitimately slow.",
        triggers: &[
            "timeout while waiting for state",
            "context deadline exceeded",
            "waiter state transitioned to failed",
            "timed out waiting for",
            "i/o timeout",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_dependency_violation",
        severity: Severity::Error,
        title: "Resource cannot be deleted due to active dependencies",
        explanation: "Another resource (ENI, subnet attachment, non-empty bucket, or security group reference) still depends on the resource being deleted.",
        common_fix: "Remove or empty dependent resources first (e.g. empty S3 bucket objects or detach ENIs), or adjust `depends_on` / `lifecycle` rules.",
        triggers: &[
            "dependencyviolation",
            "has dependencies and cannot be deleted",
            "resource is in use",
            "bucketnotempty",
            "deleteconflict",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_drift_or_unexpected_plan",
        severity: Severity::Warning,
        title: "Infrastructure drift or provider plan/apply inconsistency",
        explanation: "Remote state changed outside Terraform, or a provider returned values during apply that differed from the generated plan.",
        common_fix: "Inspect the drift diff carefully, reconcile manual changes in HCL, or upgrade the affected provider if it reported an inconsistent result.",
        triggers: &[
            "produced an unexpected new value",
            "produced an invalid plan",
            "objects have changed outside of terraform",
            "provider produced inconsistent result after apply",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "tf_deprecated",
        severity: Severity::Warning,
        title: "Deprecated Terraform argument, attribute, or feature",
        explanation: "The configuration uses a provider argument or Terraform syntax that is scheduled for removal in a future release.",
        common_fix: "Replace the deprecated argument or block with the alternative suggested in the warning before upgrading providers.",
        triggers: &[
            "argument is deprecated",
            "attribute is deprecated",
            "is deprecated",
            "deprecated:",
        ],
        required_all: &[],
    },
];

static TERRAFORM_EVENT_RULES: &[EventRule] = &[
    EventRule {
        id: "tf_progress_noise",
        category: "noise",
        summary: "Polling / refresh progress lines",
        triggers: &[
            "still creating...",
            "still modifying...",
            "still destroying...",
            "still reading...",
            "refreshing state...",
            "preparing import...",
            "reading...",
        ],
        is_noise: true,
    },
    EventRule {
        id: "tf_init_noise",
        category: "noise",
        summary: "Provider/module initialization chatter",
        triggers: &[
            "- finding ",
            "- installing ",
            "- reusing previous version",
            "- using previously-installed",
            "initializing provider plugins",
            "initializing the backend",
            "initializing modules",
        ],
        is_noise: true,
    },
    EventRule {
        id: "tf_plan_summary",
        category: "plan",
        summary: "Plan summary",
        triggers: &["plan: ", "no changes. your infrastructure matches"],
        is_noise: false,
    },
    EventRule {
        id: "tf_apply_complete",
        category: "apply",
        summary: "Apply completed",
        triggers: &["apply complete!", "destroy complete!"],
        is_noise: false,
    },
    EventRule {
        id: "tf_resource_created",
        category: "lifecycle",
        summary: "Resource created",
        triggers: &["creation complete after"],
        is_noise: false,
    },
    EventRule {
        id: "tf_resource_modified",
        category: "lifecycle",
        summary: "Resource modified",
        triggers: &["modifications complete after"],
        is_noise: false,
    },
    EventRule {
        id: "tf_resource_destroyed",
        category: "lifecycle",
        summary: "Resource destroyed",
        triggers: &["destruction complete after"],
        is_noise: false,
    },
    EventRule {
        id: "tf_init_success",
        category: "init",
        summary: "Terraform initialized",
        triggers: &[
            "has been successfully initialized",
            "the configuration is valid",
        ],
        is_noise: false,
    },
];

/// Structured Terraform / OpenTofu execution and plan analytics extracted from logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformAnalytics {
    pub operation: Option<String>,
    pub version: Option<String>,
    pub changes: TerraformChangeCounts,
    pub no_changes: bool,
    pub drift_detected: bool,
    pub state_lock_id: Option<String>,
    pub destructive_resources: Vec<TerraformResourceAction>,
    pub provider_breakdown: Vec<TerraformProviderCount>,
    pub slowest_resources: Vec<TerraformResourceTiming>,
    pub completed_operations: usize,
    pub errored_resources: Vec<String>,
}

impl TerraformAnalytics {
    /// Returns `true` when the plan includes any resource add, change, destroy, replace, or import.
    pub fn has_plan_changes(&self) -> bool {
        self.changes.to_add > 0
            || self.changes.to_change > 0
            || self.changes.to_destroy > 0
            || self.changes.to_replace > 0
            || self.changes.to_import > 0
    }
}

/// Planned and applied resource change counts for a Terraform/OpenTofu run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformChangeCounts {
    pub to_add: usize,
    pub to_change: usize,
    pub to_destroy: usize,
    pub to_replace: usize,
    pub to_import: usize,
    pub added: usize,
    pub changed: usize,
    pub destroyed: usize,
    pub imported: usize,
}

/// A resource scheduled for or undergoing a destructive action (`destroy` or `replace`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformResourceAction {
    pub address: String,
    pub action: String,
}

/// Number of unique resource addresses observed per Terraform provider prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformProviderCount {
    pub provider: String,
    pub resource_count: usize,
}

/// Duration recorded for a completed Terraform resource operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformResourceTiming {
    pub address: String,
    pub action: String,
    pub duration_secs: u64,
}

/// Deterministic, thread-local accumulator for Terraform/OpenTofu analytics.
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

impl TerraformAccumulator {
    /// Extracts Terraform/OpenTofu analytics from a single ANSI-stripped log line.
    pub fn ingest_line(&mut self, clean_line: &str, parsed: &ParsedLine<'_>) {
        let trimmed = clean_line.trim();
        if trimmed.is_empty() {
            return;
        }

        if looks_like_tf_json(trimmed) {
            self.ingest_json_line(trimmed);
            return;
        }

        // Check `TF_LOG` error vertex lines: `... [ERROR] vertex "<addr>" error: ...`
        if parsed.severity == Severity::Error
            && let Some(addr) = extract_tf_log_error_vertex(trimmed)
        {
            self.record_resource(addr);
            self.errored_resources.insert(addr.to_owned());
        }

        // Strip optional box-drawing framing (`│`, `|`) for diagnostic metadata extraction.
        let inner = strip_box_prefix(trimmed).trim();

        // Version headers.
        if self.version.is_none()
            && let Some(ver) = extract_text_version(inner)
        {
            self.version = Some(ver);
        }

        // Lock diagnostics.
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

        // Drift detection.
        if contains_ascii_ignore_case(
            inner.as_bytes(),
            b"objects have changed outside of terraform",
        ) || contains_ascii_ignore_case(
            inner.as_bytes(),
            b"objects have changed outside of opentofu",
        ) {
            self.drift_detected = true;
        }

        // Init / validate operation markers.
        if contains_ascii_ignore_case(inner.as_bytes(), b"initializing the backend")
            || contains_ascii_ignore_case(inner.as_bytes(), b"initializing provider plugins")
            || contains_ascii_ignore_case(inner.as_bytes(), b"has been successfully initialized")
        {
            self.set_operation(OP_INIT);
        } else if contains_ascii_ignore_case(inner.as_bytes(), b"the configuration is valid") {
            self.set_operation(OP_VALIDATE);
        }

        // Plan / apply / destroy banners.
        if contains_ascii_ignore_case(inner.as_bytes(), b"no changes. your infrastructure matches")
        {
            self.no_changes = true;
            self.set_operation(OP_PLAN);
            return;
        }
        if let Some(counts) = parse_plan_summary_banner(inner) {
            self.summary_plan_seen = true;
            self.summary_to_add += counts.to_add;
            self.summary_to_change += counts.to_change;
            self.summary_to_destroy += counts.to_destroy;
            self.summary_to_import += counts.to_import;
            self.set_operation(OP_PLAN);
            return;
        }
        if let Some(counts) = parse_apply_summary_banner(inner) {
            self.added += counts.added;
            self.changed += counts.changed;
            self.destroyed += counts.destroyed;
            self.imported += counts.imported;
            self.set_operation(OP_APPLY);
            return;
        }
        if let Some(destroyed) = parse_destroy_summary_banner(inner) {
            self.destroyed += destroyed;
            self.set_operation(OP_DESTROY);
            return;
        }

        // Plan action headers: `# <addr> will be ...` / `# <addr> must be replaced`.
        if let Some((addr, action)) = parse_plan_action_header(inner) {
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
            return;
        }

        // Resource lifecycle lines: `<addr>: Destroying...`, `<addr>: Creation complete after 12s`.
        if let Some(lifecycle) = parse_lifecycle_line(inner) {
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
    }

    fn ingest_json_line(&mut self, line: &str) {
        let Some(msg_type) = extract_json_raw_str(line, "type") else {
            return;
        };

        match msg_type {
            "version" => {
                if self.version.is_none() {
                    if let Some(ver) = extract_json_raw_str(line, "terraform") {
                        self.version = Some(ver.to_owned());
                    } else if let Some(ver) = extract_json_raw_str(line, "tofu") {
                        self.version = Some(format!("OpenTofu {ver}"));
                    }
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
                let Some(change) = extract_json_object(line, "change") else {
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
                if let Some(change) = extract_json_object(line, "change")
                    && let Some(res) = extract_json_object(change, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                }
            }
            "apply_start" => {
                self.set_operation(OP_APPLY);
                if let Some(hook) = extract_json_object(line, "hook")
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
                if let Some(hook) = extract_json_object(line, "hook")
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
                if let Some(hook) = extract_json_object(line, "hook") {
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
                if let Some(hook) = extract_json_object(line, "hook")
                    && let Some(res) = extract_json_object(hook, "resource")
                    && let Some(addr) = extract_json_raw_str(res, "addr")
                {
                    self.record_resource(addr);
                    self.errored_resources.insert(addr.to_owned());
                }
            }
            "diagnostic" => {
                if let Some(diag) = extract_json_object(line, "diagnostic") {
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

    /// Merges another thread-local `TerraformAccumulator` into `self` deterministically.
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

    /// Finalizes accumulated Terraform metrics into a sorted `TerraformAnalytics` snapshot.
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

/// Returns the compiled Terraform / OpenTofu rule set.
pub fn rules() -> &'static RuleSet {
    TERRAFORM_RULES.get_or_init(|| RuleSet::compile(TERRAFORM_ERROR_RULES, TERRAFORM_EVENT_RULES))
}

/// Parses a Terraform or OpenTofu log line (CLI text, box-drawing diagnostics, `TF_LOG`, or `-json`) zero-copy.
pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: Severity::Debug,
            message: trimmed,
            raw,
        };
    }

    // 1. Machine-readable `-json` NDJSON lines.
    if looks_like_tf_json(trimmed) {
        return parse_json_line(raw, trimmed);
    }

    // 2. `TF_LOG` timestamped lines: `2026-12-24T10:00:00.123Z [ERROR] plugin.foo: ...`
    if let Some(parsed) = parse_tf_log_line(raw, trimmed) {
        return parsed;
    }

    // 3. Box-drawing diagnostic lines (`╷`, `╵`, `│`, or ASCII `| `).
    if trimmed == "╷" || trimmed == "╵" || trimmed == "│" || trimmed == "|" {
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: Severity::Debug,
            message: "",
            raw,
        };
    }
    if is_box_content_line(trimmed) {
        let inner = strip_box_prefix(trimmed).trim();
        if let Some(rest) = inner.strip_prefix("Error:") {
            return ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Error,
                message: rest.trim_start(),
                raw,
            };
        }
        if let Some(rest) = inner.strip_prefix("Warning:") {
            return ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Warning,
                message: rest.trim_start(),
                raw,
            };
        }
        if let Some(rest) = inner.strip_prefix("with ") {
            let addr = rest.trim_end_matches(',').trim();
            let comp = is_valid_resource_address(addr).then_some(addr);
            return ParsedLine {
                timestamp: None,
                component: comp,
                severity: Severity::Debug,
                message: inner,
                raw,
            };
        }
        if is_diagnostic_metadata_line(inner) {
            return ParsedLine {
                timestamp: None,
                component: None,
                severity: Severity::Debug,
                message: inner,
                raw,
            };
        }
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: infer_severity_from_text(inner),
            message: inner,
            raw,
        };
    }

    // 4. Plain CLI `Error:` / `Warning:` lines (non-boxed legacy output).
    if let Some(rest) = trimmed.strip_prefix("Error:") {
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: Severity::Error,
            message: rest.trim_start(),
            raw,
        };
    }
    if let Some(rest) = trimmed.strip_prefix("Warning:") {
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: Severity::Warning,
            message: rest.trim_start(),
            raw,
        };
    }

    // 5. Plan action headers (`# aws_instance.web will be created`).
    if let Some((addr, _)) = parse_plan_action_header(trimmed) {
        return ParsedLine {
            timestamp: None,
            component: Some(addr),
            severity: Severity::Info,
            message: trimmed,
            raw,
        };
    }

    // 6. Plan diff body lines — keep at Debug so HCL attributes like `error_document = "error.html"`
    // do not inflate error counts.
    if is_plan_diff_body_line(trimmed) {
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: Severity::Debug,
            message: trimmed,
            raw,
        };
    }

    // 7. Resource lifecycle lines (`aws_instance.web: Creation complete after 12s`).
    if let Some(lifecycle) = parse_lifecycle_line(trimmed) {
        let severity = match lifecycle.kind {
            LifecycleKind::Refresh => Severity::Debug,
            _ => Severity::Info,
        };
        return ParsedLine {
            timestamp: None,
            component: Some(lifecycle.addr),
            severity,
            message: trimmed,
            raw,
        };
    }
    if let Some((addr, rest)) = split_resource_colon(trimmed)
        && (rest.starts_with("Still creating...")
            || rest.starts_with("Still modifying...")
            || rest.starts_with("Still destroying...")
            || rest.starts_with("Still reading..."))
    {
        return ParsedLine {
            timestamp: None,
            component: Some(addr),
            severity: Severity::Debug,
            message: rest,
            raw,
        };
    }

    // 8. Plan / Apply / Destroy summary banners.
    if trimmed.starts_with("Plan: ")
        || trimmed.starts_with("Apply complete!")
        || trimmed.starts_with("Destroy complete!")
        || trimmed.starts_with("No changes.")
    {
        return ParsedLine {
            timestamp: None,
            component: None,
            severity: Severity::Info,
            message: trimmed,
            raw,
        };
    }

    ParsedLine {
        timestamp: None,
        component: None,
        severity: infer_severity_from_text(trimmed),
        message: trimmed,
        raw,
    }
}

fn looks_like_tf_json(trimmed: &str) -> bool {
    trimmed.starts_with('{') && (trimmed.contains("\"@level\"") || trimmed.contains("\"@module\""))
}

fn parse_json_line<'a>(raw: &'a str, trimmed: &'a str) -> ParsedLine<'a> {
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

    ParsedLine {
        timestamp,
        component,
        severity,
        message,
        raw,
    }
}

fn parse_tf_log_line<'a>(raw: &'a str, trimmed: &'a str) -> Option<ParsedLine<'a>> {
    // Expect leading ISO-8601 date-time like `2026-12-24T10:00:00.123Z [ERROR] ...`.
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

    let (component, message) = if rest.starts_with("plugin.") {
        match rest.split_once(':') {
            Some((comp, msg)) => (Some(comp.trim()), msg.trim_start()),
            None => (None, rest),
        }
    } else if let Some(addr) = extract_tf_log_error_vertex(rest) {
        (Some(addr), rest)
    } else {
        (None, rest)
    };

    Some(ParsedLine {
        timestamp: Some(timestamp),
        component,
        severity,
        message,
        raw,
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
    // Numbered HCL source snippet line inside diagnostics: `12:   bucket = "foo"`.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanAction {
    Create,
    Update,
    Destroy,
    Replace,
    Import,
    Read,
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

enum LifecycleKind {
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

struct LifecycleLine<'a> {
    addr: &'a str,
    kind: LifecycleKind,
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

struct PlanSummaryCounts {
    to_add: usize,
    to_change: usize,
    to_destroy: usize,
    to_import: usize,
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

struct ApplySummaryCounts {
    added: usize,
    changed: usize,
    destroyed: usize,
    imported: usize,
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

fn extract_text_version(inner: &str) -> Option<String> {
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

fn looks_like_lock_id(token: &str) -> bool {
    token.len() >= 8
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Parses Terraform durations such as `12s`, `1m30s`, `1h2m3s`, or `450ms` into whole seconds.
fn parse_duration_secs(text: &str) -> u64 {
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
            // Skip module name and optional `[index]` before the next `.`.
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

fn is_valid_resource_address(addr: &str) -> bool {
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

fn extract_provider(addr: &str) -> Option<&str> {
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

/// Finds the slice starting right at the value of a top-level `key` inside a JSON object string.
fn find_top_level_json_value<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'}') || i >= bytes.len() {
            return None;
        }
        if bytes[i] != b'"' {
            return None;
        }
        let key_start = i + 1;
        let key_end = scan_json_string_end(bytes, key_start)?;
        let current_key = &obj[key_start..key_end];
        i = key_end + 1;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        if current_key == key {
            return Some(&obj[i..]);
        }

        i = skip_json_value(bytes, i)?;
    }
    None
}

fn scan_json_string_end(bytes: &[u8], content_start: usize) -> Option<usize> {
    let mut i = content_start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    let first = *bytes.get(start)?;
    match first {
        b'"' => {
            let end = scan_json_string_end(bytes, start + 1)?;
            Some(end + 1)
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        let end = scan_json_string_end(bytes, i + 1)?;
                        i = end + 1;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']') {
                i += 1;
            }
            Some(i)
        }
    }
}

fn extract_json_raw_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let val = find_top_level_json_value(obj, key)?;
    let bytes = val.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let end = scan_json_string_end(bytes, 1)?;
    Some(&val[1..end])
}

fn extract_json_object<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let val = find_top_level_json_value(obj, key)?;
    let bytes = val.as_bytes();
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let end = skip_json_value(bytes, 0)?;
    Some(&val[..end])
}

fn extract_json_u64(obj: &str, key: &str) -> Option<u64> {
    let val = find_top_level_json_value(obj, key)?;
    let digits_end = val
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(val.len());
    if digits_end == 0 {
        return None;
    }
    val[..digits_end].parse::<u64>().ok()
}

fn extract_json_number_u64(obj: &str, key: &str) -> Option<u64> {
    let val = find_top_level_json_value(obj, key)?;
    let num_end = val
        .bytes()
        .position(|b| !b.is_ascii_digit() && b != b'.')
        .unwrap_or(val.len());
    if num_end == 0 {
        return None;
    }
    val[..num_end]
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
}

#[cfg(test)]
mod tests {
    use super::{TerraformAccumulator, extract_provider, parse_duration_secs, parse_line, rules};
    use crate::source::Severity;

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
            let parsed = parse_line(line);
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
            acc.ingest_line(line, &parsed);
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
            let parsed = parse_line(line);
            acc.ingest_line(line, &parsed);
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
            let parsed = parse_line(line);
            if line.contains("\"apply_progress\"") {
                assert_eq!(parsed.severity, Severity::Debug);
            }
            if line.contains("\"diagnostic\"") {
                assert_eq!(parsed.severity, Severity::Error);
                assert_eq!(parsed.component, Some("aws_db_instance.main"));
            }
            acc.ingest_line(line, &parsed);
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
        let parsed = parse_line(line);
        assert_eq!(parsed.timestamp, Some("2026-12-24T10:00:00.123Z"));
        assert_eq!(parsed.severity, Severity::Error);
        assert_eq!(parsed.component, Some("aws_instance.api"));

        let mut acc = TerraformAccumulator::default();
        acc.ingest_line(line, &parsed);
        let a = acc.finalize(false).expect("analytics present");
        assert_eq!(a.errored_resources, vec!["aws_instance.api".to_owned()]);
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

    #[test]
    fn merge_is_deterministic_across_chunk_splits() {
        let mut left = TerraformAccumulator::default();
        let l1 = "  # aws_instance.web will be destroyed";
        left.ingest_line(l1, &parse_line(l1));
        let l2 = "aws_instance.web: Destruction complete after 10s";
        left.ingest_line(l2, &parse_line(l2));

        let mut right = TerraformAccumulator::default();
        let r1 = "  # aws_instance.web must be replaced";
        right.ingest_line(r1, &parse_line(r1));
        let r2 = "aws_instance.web: Destruction complete after 25s";
        right.ingest_line(r2, &parse_line(r2));

        let mut forward = left;
        forward.merge(right);
        let fa = forward.finalize(false).expect("merged analytics");
        assert_eq!(fa.destructive_resources.len(), 1);
        assert_eq!(fa.destructive_resources[0].action, "replace");
        assert_eq!(fa.slowest_resources[0].duration_secs, 25);
        assert_eq!(fa.completed_operations, 2);
    }
}
