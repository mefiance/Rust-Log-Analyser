use std::sync::OnceLock;
use std::time::Instant;

use rayon::prelude::{IntoParallelIterator, ParallelIterator};

use crate::detect::detect_from_content;
use crate::docker;
use crate::git;
use crate::helm;
use crate::k3s;
use crate::os;
use crate::rules::{RuleSet, infer_severity_from_text};
use crate::scan::{
    for_each_line_fast, normalize_input_encoding, split_newline_chunks, strip_ansi_cow,
};
use crate::source::{LogSource, ParsedLine};
use crate::summary::{ChunkAccumulator, FinalizeMeta, LogReport};
use crate::terraform;

const PARALLEL_THRESHOLD_BYTES: usize = 64 * 1024;
static GENERIC_RULES: OnceLock<RuleSet> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct AnalyzeOptions {
    pub source: LogSource,
    pub threads: Option<usize>,
    pub max_events: usize,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub command_hint: Option<LogSource>,
    pub path_hint: Option<LogSource>,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            source: LogSource::Auto,
            threads: None,
            max_events: 15,
            command: None,
            exit_code: None,
            command_hint: None,
            path_hint: None,
        }
    }
}

pub fn analyze_bytes(data: &[u8], options: &AnalyzeOptions) -> LogReport {
    let start = Instant::now();
    let normalized = normalize_input_encoding(data);
    let input = normalized.as_ref();
    let resolved_source = resolve_source(input, options);

    let use_single_thread = input.len() < PARALLEL_THRESHOLD_BYTES || options.threads == Some(1);
    let (accumulator, threads_used) = if use_single_thread {
        (process_chunk(input, resolved_source), 1usize)
    } else if let Some(requested_threads) = options.threads.filter(|&t| t > 1) {
        if let Ok(pool) = rayon::ThreadPoolBuilder::new()
            .num_threads(requested_threads)
            .build()
        {
            let target_chunks = requested_threads.saturating_mul(4).max(1);
            let chunks = split_newline_chunks(input, target_chunks);
            let accumulators: Vec<ChunkAccumulator> = pool.install(|| {
                chunks
                    .into_par_iter()
                    .map(|chunk| process_chunk(chunk, resolved_source))
                    .collect()
            });
            (merge_in_order(accumulators), requested_threads)
        } else {
            (process_chunk(input, resolved_source), 1usize)
        }
    } else {
        let workers = rayon::current_num_threads().max(1);
        let target_chunks = workers.saturating_mul(4).max(1);
        let chunks = split_newline_chunks(input, target_chunks);
        let accumulators: Vec<ChunkAccumulator> = chunks
            .into_par_iter()
            .map(|chunk| process_chunk(chunk, resolved_source))
            .collect();
        (merge_in_order(accumulators), workers)
    };

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    accumulator.finalize(FinalizeMeta {
        source: resolved_source,
        command: options.command.clone(),
        exit_code: options.exit_code,
        bytes_processed: data.len(),
        threads_used,
        elapsed_ms,
        max_events: options.max_events,
    })
}

fn resolve_source(data: &[u8], options: &AnalyzeOptions) -> LogSource {
    if options.source != LogSource::Auto {
        return options.source;
    }
    if let Some(hint) = options.command_hint {
        return hint;
    }
    if let Some(hint) = options.path_hint {
        return hint;
    }
    detect_from_content(data)
}

fn merge_in_order(accumulators: Vec<ChunkAccumulator>) -> ChunkAccumulator {
    accumulators
        .into_iter()
        .fold(ChunkAccumulator::default(), |mut acc, item| {
            acc.merge(item);
            acc
        })
}

fn process_chunk(chunk: &[u8], source: LogSource) -> ChunkAccumulator {
    let mut acc = ChunkAccumulator::for_source(source);
    let rules = rules_for(source);

    for_each_line_fast(chunk, |raw_line| {
        let clean = strip_ansi_cow(raw_line);
        match source {
            LogSource::Terraform => {
                let detailed = terraform::parse_line_detailed(clean.as_ref());
                acc.ingest_terraform(&detailed);
                acc.ingest(detailed.parsed, rules);
            }
            LogSource::Helm => {
                let detailed = helm::parse_line_detailed(clean.as_ref());
                acc.ingest_helm(&detailed);
                acc.ingest(detailed.parsed, rules);
            }
            _ => {
                let parsed = parse_for_source(source, clean.as_ref());
                acc.ingest(parsed, rules);
            }
        }
    });

    acc
}

fn rules_for(source: LogSource) -> &'static RuleSet {
    match source {
        LogSource::Docker => docker::rules(),
        LogSource::K3s => k3s::rules(),
        LogSource::Os => os::rules(),
        LogSource::Git => git::rules(),
        LogSource::Terraform => terraform::rules(),
        LogSource::Helm => helm::rules(),
        LogSource::Generic | LogSource::Auto => {
            GENERIC_RULES.get_or_init(|| RuleSet::compile(&[], &[]))
        }
    }
}

fn parse_for_source(source: LogSource, line: &str) -> ParsedLine<'_> {
    match source {
        LogSource::Docker => docker::parse_line(line),
        LogSource::K3s => k3s::parse_line(line),
        LogSource::Os => os::parse_line(line),
        LogSource::Git => git::parse_line(line),
        LogSource::Terraform => terraform::parse_line(line),
        LogSource::Helm => helm::parse_line(line),
        LogSource::Generic | LogSource::Auto => ParsedLine {
            timestamp: None,
            component: None,
            severity: infer_severity_from_text(line),
            message: line,
            raw: line,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{AnalyzeOptions, analyze_bytes};
    use crate::source::{HealthStatus, LogSource};

    #[test]
    fn single_and_multithreaded_analysis_are_deterministic() {
        let mut payload = String::with_capacity(300 * 1024);
        for i in 0..4500 {
            match i % 10 {
                0 => payload.push_str("api-1  | 2026-12-12T06:00:00Z ERROR bind: address already in use\n"),
                1 => payload.push_str("db-1   | 2026-12-12T06:00:01Z INFO database system is ready to accept connections\n"),
                2 => payload.push_str("api-1  | 2026-12-12T06:00:02Z WARN custom transient timeout on shard 42\n"),
                _ => payload.push_str("api-1  | 2026-12-12T06:00:03Z INFO GET /healthz 200 OK\n"),
            }
        }
        assert!(payload.len() > 256 * 1024);

        let single = analyze_bytes(
            payload.as_bytes(),
            &AnalyzeOptions {
                source: LogSource::Docker,
                threads: Some(1),
                ..AnalyzeOptions::default()
            },
        );
        let multi = analyze_bytes(
            payload.as_bytes(),
            &AnalyzeOptions {
                source: LogSource::Docker,
                threads: Some(4),
                ..AnalyzeOptions::default()
            },
        );

        assert_eq!(single.stats.threads_used, 1);
        assert_eq!(multi.stats.threads_used, 4);
        assert_eq!(single.health, HealthStatus::Broken);
        assert_eq!(single.health, multi.health);
        assert_eq!(single.findings, multi.findings);
        assert_eq!(single.unknown_errors, multi.unknown_errors);
        assert_eq!(single.main_events, multi.main_events);
        assert_eq!(single.stats.total_lines, multi.stats.total_lines);
        assert_eq!(single.stats.error_lines, multi.stats.error_lines);
    }

    #[test]
    fn healthy_logs_report_ok_and_condense_events() {
        let logs = "\
db-1   | 2026-12-12T06:00:00Z INFO database system is ready to accept connections\n\
api-1  | 2026-12-12T06:00:01Z INFO server listening on 0.0.0.0:8080\n\
api-1  | 2026-12-12T06:00:02Z INFO GET /healthz 200 OK\n\
api-1  | 2026-12-12T06:00:03Z INFO GET /healthz 200 OK\n";

        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        assert_eq!(report.source, LogSource::Docker);
        assert_eq!(report.health, HealthStatus::Healthy);
        assert!(report.findings.is_empty());
        assert_eq!(report.main_events.len(), 2);
        assert_eq!(report.stats.collapsed_noise_lines, 2);
    }

    #[test]
    fn terraform_multithreaded_analysis_is_deterministic() {
        let mut payload = String::with_capacity(300 * 1024);
        for i in 0..6000 {
            match i % 8 {
                0 => payload.push_str("  # aws_instance.web must be replaced\n"),
                1 => payload.push_str("aws_instance.web: Creation complete after 12s [id=i-1]\n"),
                2 => payload.push_str("  # google_storage_bucket.old will be destroyed\n"),
                3 => {
                    payload.push_str("google_storage_bucket.old: Destruction complete after 30s\n")
                }
                4 => payload.push_str("│ Error: Error acquiring the state lock\n"),
                5 => payload.push_str("│   ID:        a1b2c3d4-e5f6-7890-abcd-ef1234567890\n"),
                _ => payload.push_str("aws_instance.web: Still creating... [10s elapsed]\n"),
            }
        }
        assert!(payload.len() > 256 * 1024);

        let single = analyze_bytes(
            payload.as_bytes(),
            &AnalyzeOptions {
                source: LogSource::Terraform,
                threads: Some(1),
                ..AnalyzeOptions::default()
            },
        );
        let multi = analyze_bytes(
            payload.as_bytes(),
            &AnalyzeOptions {
                source: LogSource::Terraform,
                threads: Some(4),
                ..AnalyzeOptions::default()
            },
        );

        assert_eq!(single.stats.threads_used, 1);
        assert_eq!(multi.stats.threads_used, 4);
        assert_eq!(single.health, multi.health);
        assert_eq!(single.findings, multi.findings);
        assert_eq!(single.unknown_errors, multi.unknown_errors);
        assert_eq!(single.main_events, multi.main_events);
        assert_eq!(single.terraform, multi.terraform);
        assert!(single.terraform.is_some());
    }

    #[test]
    fn terraform_detailed_exitcode_2_with_plan_changes_is_healthy() {
        let logs = "\
Terraform v1.9.8\n\
  # aws_s3_bucket.data will be created\n\
Plan: 1 to add, 0 to change, 0 to destroy.\n";

        let report = analyze_bytes(
            logs.as_bytes(),
            &AnalyzeOptions {
                exit_code: Some(2),
                ..AnalyzeOptions::default()
            },
        );

        assert_eq!(report.source, LogSource::Terraform);
        assert_eq!(report.health, HealthStatus::Healthy);
        let tf = report.terraform.expect("terraform analytics");
        assert!(tf.has_plan_changes());
        assert_eq!(tf.changes.to_add, 1);
    }

    #[test]
    fn helm_multithreaded_analysis_is_deterministic() {
        let mut payload = String::with_capacity(300 * 1024);
        for i in 0..6000 {
            match i % 6 {
                0 => payload.push_str("client.go:142: [debug] creating 2 resource(s)\n"),
                1 => payload.push_str(
                    "hooks.go:167: [debug] executing 1 pre-upgrade hooks for db-migrate\n",
                ),
                2 => payload
                    .push_str("Error: UPGRADE FAILED: failed pre-upgrade: job db-migrate failed\n"),
                3 => payload.push_str("Release \"api\" has been upgraded. Happy Helming!\n"),
                _ => payload.push_str("wait.go:99: [debug] not ready: pod api-0\n"),
            }
        }
        assert!(payload.len() > 256 * 1024);

        let single = analyze_bytes(
            payload.as_bytes(),
            &AnalyzeOptions {
                source: LogSource::Helm,
                threads: Some(1),
                ..AnalyzeOptions::default()
            },
        );
        let multi = analyze_bytes(
            payload.as_bytes(),
            &AnalyzeOptions {
                source: LogSource::Helm,
                threads: Some(4),
                ..AnalyzeOptions::default()
            },
        );

        assert_eq!(single.stats.threads_used, 1);
        assert_eq!(multi.stats.threads_used, 4);
        assert_eq!(single.health, multi.health);
        assert_eq!(single.findings, multi.findings);
        assert_eq!(single.unknown_errors, multi.unknown_errors);
        assert_eq!(single.main_events, multi.main_events);
        assert_eq!(single.helm, multi.helm);
        assert!(single.helm.is_some());
    }
}
