use std::path::Path;
use rla_core::Severity;
use crate::analyzer::ConfigAnalyzer;
use crate::model::{ConfigFormat, Diagnostic, FixSafety, Remediation, SandboxOutcome, Span, Stage, TextEdit};
use crate::sandbox;

const INSTRUCTIONS: &[&str] = &[
    "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY",
    "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL",
];

pub struct DockerfileAnalyzer;

impl ConfigAnalyzer for DockerfileAnalyzer {
    fn format(&self) -> ConfigFormat {
        ConfigFormat::Dockerfile
    }

    fn check_syntax(&self, src: &str, out: &mut Vec<Diagnostic>) {
        let mut saw_from = false;
        let mut offset = 0usize;

        for raw_line in src.split_inclusive('\n') {
            let line_start = offset;
            offset += raw_line.len();

            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let leading_ws = raw_line.len() - raw_line.trim_start().len();
            let kw_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
            let kw = &trimmed[..kw_end];
            let kw_span = Span {
                start: line_start + leading_ws,
                end: line_start + leading_ws + kw_end,
            };

            let upper = kw.to_ascii_uppercase();
            if upper == "FROM" {
                saw_from = true;
            } else if !INSTRUCTIONS.contains(&upper.as_str()) {
                let suggestion = closest_instruction(&upper);
                let remediation = suggestion.map(|fixed| Remediation::TextPatch {
                    summary: format!("Replace typo `{kw}` with `{fixed}`"),
                    safety: FixSafety::Safe,
                    edits: vec![TextEdit { span: kw_span, replacement: fixed.to_string() }],
                });

                out.push(Diagnostic {
                    id: "docker_unknown_instruction",
                    stage: Stage::Syntax,
                    severity: Severity::Error,
                    span: Some(kw_span),
                    message: format!("Unknown Dockerfile instruction `{kw}`"),
                    explanation: "Docker will reject unrecognized instructions during build.".into(),
                    remediation,
                });
            }
        }

        if !saw_from {
            out.push(Diagnostic {
                id: "docker_missing_from",
                stage: Stage::Syntax,
                severity: Severity::Error,
                span: None,
                message: "Dockerfile is missing a `FROM` instruction".into(),
                explanation: "Every build stage must begin with a base image (`FROM <image>`).".into(),
                remediation: None,
            });
        }
    }

    fn check_logic(&self, src: &str, out: &mut Vec<Diagnostic>) {
        let mut has_user = false;
        let mut offset = 0usize;

        for raw_line in src.split_inclusive('\n') {
            let line_start = offset;
            offset += raw_line.len();
            let trimmed = raw_line.trim();
            let upper = trimmed.to_ascii_uppercase();

            if upper.starts_with("USER ") {
                has_user = true;
            }

            if upper.starts_with("FROM ") && (trimmed.contains(":latest") || !trimmed.contains(':')) {
                out.push(Diagnostic {
                    id: "docker_unpinned_base_image",
                    stage: Stage::Logic,
                    severity: Severity::Warning,
                    span: Some(Span { start: line_start, end: line_start + raw_line.trim_end().len() }),
                    message: "Base image uses `:latest` or omits an explicit tag".into(),
                    explanation: "Unpinned images cause non-reproducible builds and surprise breakages.".into(),
                    remediation: None, // Unsafe to auto-guess a version tag without user choice
                });
            }

            if upper.contains("APT-GET INSTALL") && !upper.contains("RM -RF /VAR/LIB/APT/LISTS") {
                out.push(Diagnostic {
                    id: "docker_apt_cache_bloat",
                    stage: Stage::Logic,
                    severity: Severity::Warning,
                    span: Some(Span { start: line_start, end: line_start + raw_line.trim_end().len() }),
                    message: "`apt-get install` without cleaning `/var/lib/apt/lists/*`".into(),
                    explanation: "Leaves cached package lists inside the image layer, bloating image size.".into(),
                    remediation: None,
                });
            }
        }

        if !has_user {
            out.push(Diagnostic {
                id: "docker_runs_as_root",
                stage: Stage::Logic,
                severity: Severity::Warning,
                span: None,
                message: "No `USER` instruction found; container defaults to `root`".into(),
                explanation: "Running processes as root increases blast radius if compromised.".into(),
                remediation: None,
            });
        }
    }

    fn verify_sandbox(&self, path: &Path, _src: &str, timeout_secs: u64) -> anyhow::Result<Option<SandboxOutcome>> {
        sandbox::verify_dockerfile(path, timeout_secs).map(Some)
    }
}

fn closest_instruction(input: &str) -> Option<&'static str> {
    INSTRUCTIONS.iter().copied().find(|&cand| levenshtein(input, cand) <= 2)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = if ca == cb { prev } else { 1 + prev.min(cur).min(row[j]) };
            prev = cur;
        }
    }
    row[b_chars.len()]
}