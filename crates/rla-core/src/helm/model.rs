use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmAnalytics {
    pub operation: Option<String>,
    pub release: Option<String>,
    pub namespace: Option<String>,
    pub revision: Option<u32>,
    pub status: Option<String>,
    pub chart: Option<String>,
    pub chart_version: Option<String>,
    pub rolled_back: bool,
    pub atomic_rollback: bool,
    pub wait_timeout: Option<String>,
    pub resources_created: usize,
    pub resources_updated: usize,
    pub resources_deleted: usize,
    pub lint_charts: usize,
    pub lint_failed_charts: usize,
    pub hooks: Vec<HelmHookEvent>,
    pub failed_templates: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmHookEvent {
    pub phase: String,
    pub target: String,
    pub status: String,
}
