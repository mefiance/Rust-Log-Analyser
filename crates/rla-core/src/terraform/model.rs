use serde::{Deserialize, Serialize};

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
    pub fn has_plan_changes(&self) -> bool {
        self.changes.to_add > 0
            || self.changes.to_change > 0
            || self.changes.to_destroy > 0
            || self.changes.to_replace > 0
            || self.changes.to_import > 0
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformResourceAction {
    pub address: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformProviderCount {
    pub provider: String,
    pub resource_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraformResourceTiming {
    pub address: String,
    pub action: String,
    pub duration_secs: u64,
}
