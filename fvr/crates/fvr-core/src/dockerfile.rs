use crate::analyzer::ConfigAnalyzer;
use crate::model::{
    ConfigFormat, Diagnostic, FixSafety, Remediation, Severity, Span, Stage, TextEdit,
};

const INSTRUCTIONS: &[&str] = &[
    "ADD",
    "ARG",
    "CMD",
    "COPY",
    "ENTRYPOINT",
    "ENV",
    "EXPOSE",
    "FROM",
    "HEALTHCHECK",
    "LABEL",
    "MAINTAINER",
    "ONBUILD",
    "RUN",
    "SHELL",
    "STOPSIGNAL",
    "USER",
    "VOLUME",
    "WORKDIR",
];

pub struct DockerfileAnalyzer;

struct LogicalInstruction {
    keyword: String,
    keyword_upper: String,
    keyword_span: Span,
    full_span: Span,
    body: String,
}

impl ConfigAnalyzer for DockerfileAnalyzer {
    fn format(&self) -> ConfigFormat {
        ConfigFormat::Dockerfile
    }

    fn check_syntax(&self, src: &str, out: &mut Vec<Diagnostic>) {
        let instructions = parse_instructions(src);
        let mut saw_from = false;

        for inst in &instructions {
            if inst.keyword_upper == "FROM" {
                saw_from = true;
            }
            if INSTRUCTIONS.contains(&inst.keyword_upper.as_str()) {
                if inst.keyword != inst.keyword_upper {
                    out.push(Diagnostic {
                        id: "docker_lowercase_instruction".into(),
                        stage: Stage::Syntax,
                        severity: Severity::Warning,
                        span: Some(inst.keyword_span),
                        message: format!(
                            "Instruction `{}` should be uppercase `{}`",
                            inst.keyword, inst.keyword_upper
                        ),
                        explanation: "Uppercase instructions match Dockerfile convention and improve readability.".into(),
                        remediation: Some(Remediation::TextPatch {
                            summary: format!("Replace `{}` with `{}`", inst.keyword, inst.keyword_upper),
                            safety: FixSafety::Safe,
                            edits: vec![TextEdit {
                                span: inst.keyword_span,
                                replacement: inst.keyword_upper.clone(),
                            }],
                        }),
                    });
                }
            } else {
                let suggestion = closest_instruction(&inst.keyword_upper);
                let remediation = suggestion.map(|fixed| Remediation::TextPatch {
                    summary: format!("Replace typo `{}` with `{fixed}`", inst.keyword),
                    safety: FixSafety::Safe,
                    edits: vec![TextEdit {
                        span: inst.keyword_span,
                        replacement: fixed.to_owned(),
                    }],
                });
                out.push(Diagnostic {
                    id: "docker_unknown_instruction".into(),
                    stage: Stage::Syntax,
                    severity: Severity::Error,
                    span: Some(inst.keyword_span),
                    message: format!("Unknown Dockerfile instruction `{}`", inst.keyword),
                    explanation: "Docker will reject unrecognized instructions during build."
                        .into(),
                    remediation,
                });
            }
        }

        if !saw_from {
            out.push(Diagnostic {
                id: "docker_missing_from".into(),
                stage: Stage::Syntax,
                severity: Severity::Error,
                span: None,
                message: "Dockerfile is missing a `FROM` instruction".into(),
                explanation: "Every build stage must begin with a base image (`FROM <image>`)."
                    .into(),
                remediation: None,
            });
        }
    }

    fn check_logic(&self, src: &str, out: &mut Vec<Diagnostic>) {
        let instructions = parse_instructions(src);
        let mut stage_aliases: Vec<String> = Vec::new();
        let mut final_stage_is_scratch = false;
        let mut final_stage_has_non_root_user = false;
        let mut saw_from = false;

        for inst in &instructions {
            match inst.keyword_upper.as_str() {
                "FROM" => {
                    saw_from = true;
                    final_stage_has_non_root_user = false;
                    let (image, alias) = parse_from_args(&inst.body);
                    let image_lower = image.to_ascii_lowercase();
                    final_stage_is_scratch = image_lower == "scratch";

                    let is_stage_ref = stage_aliases.iter().any(|a| a == &image_lower);
                    let is_dynamic_arg = image.starts_with('$');
                    if !final_stage_is_scratch
                        && !is_stage_ref
                        && !is_dynamic_arg
                        && is_unpinned_image(image)
                    {
                        out.push(Diagnostic {
                            id: "docker_unpinned_base_image".into(),
                            stage: Stage::Logic,
                            severity: Severity::Warning,
                            span: Some(inst.full_span),
                            message: format!(
                                "Base image `{image}` uses `:latest` or omits an explicit tag"
                            ),
                            explanation: "Unpinned images cause non-reproducible builds and surprise breakages.".into(),
                            remediation: Some(Remediation::Advice {
                                summary: "Pin the base image to an explicit version tag or `@sha256:` digest".into(),
                            }),
                        });
                    }

                    if let Some(name) = alias {
                        stage_aliases.push(name.to_ascii_lowercase());
                    }
                }
                "RUN" => {
                    let body_lower = inst.body.to_ascii_lowercase();
                    if body_lower.contains("apt-get install") {
                        if !body_lower.contains("rm -rf /var/lib/apt/lists") {
                            out.push(Diagnostic {
                                id: "docker_apt_cache_bloat".into(),
                                stage: Stage::Logic,
                                severity: Severity::Warning,
                                span: Some(inst.full_span),
                                message: "`apt-get install` without cleaning `/var/lib/apt/lists/*`"
                                    .into(),
                                explanation: "Leaves cached apt package lists inside the image layer, bloating image size.".into(),
                                remediation: Some(Remediation::Advice {
                                    summary: "Append `&& rm -rf /var/lib/apt/lists/*` in the same RUN layer".into(),
                                }),
                            });
                        }
                        if !has_apt_yes_flag(&body_lower) {
                            out.push(Diagnostic {
                                id: "docker_apt_missing_y".into(),
                                stage: Stage::Logic,
                                severity: Severity::Warning,
                                span: Some(inst.full_span),
                                message: "`apt-get install` without `-y`/`--yes` flag".into(),
                                explanation: "Non-interactive Docker builds fail when `apt-get` prompts for confirmation.".into(),
                                remediation: Some(Remediation::Advice {
                                    summary: "Pass `-y` or `--yes` to `apt-get install`".into(),
                                }),
                            });
                        }
                    }
                }
                "ADD" if should_prefer_copy(&inst.body) => {
                    out.push(Diagnostic {
                        id: "docker_add_instead_of_copy".into(),
                        stage: Stage::Logic,
                        severity: Severity::Warning,
                        span: Some(inst.full_span),
                        message: "Prefer `COPY` over `ADD` for local non-archive files".into(),
                        explanation: "`ADD` has implicit tar extraction and remote URL behavior; `COPY` is explicit and safer.".into(),
                        remediation: Some(Remediation::Advice {
                            summary: "Replace `ADD` with `COPY` if archive extraction is not needed".into(),
                        }),
                    });
                }
                "USER" => {
                    let user = inst
                        .body
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if !user.is_empty() && user != "root" && user != "0" {
                        final_stage_has_non_root_user = true;
                    }
                }
                _ => {}
            }
        }

        if saw_from && !final_stage_is_scratch && !final_stage_has_non_root_user {
            out.push(Diagnostic {
                id: "docker_runs_as_root".into(),
                stage: Stage::Logic,
                severity: Severity::Warning,
                span: None,
                message:
                    "Final stage has no non-root `USER` instruction; container defaults to `root`"
                        .into(),
                explanation:
                    "Running container processes as root increases blast radius if compromised."
                        .into(),
                remediation: Some(Remediation::Advice {
                    summary: "Add a non-root `USER <uid|name>` before `CMD`/`ENTRYPOINT`".into(),
                }),
            });
        }
    }
}

fn parse_instructions(src: &str) -> Vec<LogicalInstruction> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut lines = src.split_inclusive('\n').peekable();

    while let Some(raw_line) = lines.next() {
        let line_start = offset;
        offset += raw_line.len();

        let no_nl = raw_line
            .strip_suffix("\r\n")
            .or_else(|| raw_line.strip_suffix('\n'))
            .unwrap_or(raw_line);
        let trimmed = no_nl.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let leading_ws = no_nl.len() - no_nl.trim_start().len();
        let kw_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let kw = &trimmed[..kw_end];
        let keyword_span = Span {
            start: line_start + leading_ws,
            end: line_start + leading_ws + kw_end,
        };

        let mut body = trimmed[kw_end..].trim_start().to_owned();
        let mut full_end = line_start + no_nl.len();
        let mut continues = false;
        if kw_end < trimmed.len() && body.trim_end().ends_with('\\') {
            body = body
                .trim_end()
                .strip_suffix('\\')
                .unwrap_or(&body)
                .to_owned();
            body.push(' ');
            continues = true;
        }

        while continues {
            let Some(next_raw) = lines.next() else {
                break;
            };
            let next_start = offset;
            offset += next_raw.len();
            let next_no_nl = next_raw
                .strip_suffix("\r\n")
                .or_else(|| next_raw.strip_suffix('\n'))
                .unwrap_or(next_raw);
            let next_trimmed = next_no_nl.trim();
            if next_trimmed.is_empty() || next_trimmed.starts_with('#') {
                continue;
            }
            full_end = next_start + next_no_nl.len();
            if let Some(stripped) = next_trimmed.strip_suffix('\\') {
                body.push_str(stripped.trim_end());
                body.push(' ');
                continues = true;
            } else {
                body.push_str(next_trimmed);
                continues = false;
            }
        }

        out.push(LogicalInstruction {
            keyword: kw.to_owned(),
            keyword_upper: kw.to_ascii_uppercase(),
            keyword_span,
            full_span: Span {
                start: line_start + leading_ws,
                end: full_end,
            },
            body: body.trim().to_owned(),
        });
    }

    out
}

fn parse_from_args(body: &str) -> (&str, Option<&str>) {
    let mut tokens = body.split_whitespace().peekable();
    while let Some(tok) = tokens.peek() {
        if tok.starts_with("--") {
            tokens.next();
        } else {
            break;
        }
    }
    let image = tokens.next().unwrap_or("");
    let mut alias = None;
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("as") {
            alias = tokens.next();
            break;
        }
    }
    (image, alias)
}

fn is_unpinned_image(image: &str) -> bool {
    if image.is_empty() || image.contains("@sha256:") {
        return false;
    }
    let last_segment = image.rsplit('/').next().unwrap_or(image);
    match last_segment.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag.eq_ignore_ascii_case("latest"),
    }
}

fn has_apt_yes_flag(body_lower: &str) -> bool {
    body_lower
        .split_whitespace()
        .any(|tok| tok == "-y" || tok == "--yes" || tok == "--assume-yes" || tok == "-yy")
}

fn should_prefer_copy(body: &str) -> bool {
    let mut sources = Vec::new();
    for tok in body.split_whitespace() {
        if tok.starts_with("--") {
            continue;
        }
        sources.push(tok);
    }
    if sources.len() < 2 {
        return false;
    }
    let inputs = &sources[..sources.len() - 1];
    inputs.iter().all(|src| {
        let lower = src.to_ascii_lowercase();
        let is_url = lower.starts_with("http://") || lower.starts_with("https://");
        let is_archive = [
            ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext));
        !is_url && !is_archive
    })
}

fn closest_instruction(input: &str) -> Option<&'static str> {
    INSTRUCTIONS
        .iter()
        .copied()
        .map(|cand| (cand, levenshtein(input, cand)))
        .filter(|(_, dist)| *dist <= 2)
        .min_by_key(|(_, dist)| *dist)
        .map(|(cand, _)| cand)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = if ca == cb {
                prev
            } else {
                1 + prev.min(cur).min(row[j])
            };
            prev = cur;
        }
    }
    row[b_chars.len()]
}

#[cfg(test)]
mod tests {
    use super::DockerfileAnalyzer;
    use crate::analyzer::ConfigAnalyzer;
    use crate::patch::apply_safe_fixes;

    #[test]
    fn fixes_typos_and_lowercase_instructions() {
        let src = "from alpine:3.20\nCOPPY app /app\nUSER nobody\n";
        let analyzer = DockerfileAnalyzer;
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);

        assert!(diags.iter().any(|d| d.id == "docker_lowercase_instruction"));
        assert!(diags.iter().any(|d| d.id == "docker_unknown_instruction"));

        let (patched, applied) = apply_safe_fixes(src, &diags);
        assert_eq!(applied, 2);
        assert_eq!(patched, "FROM alpine:3.20\nCOPY app /app\nUSER nobody\n");
    }

    #[test]
    fn handles_multiline_run_continuations_without_false_errors() {
        let src = "\
FROM debian:bookworm-slim
RUN apt-get update \\
    && apt-get install -y --no-install-recommends \\
       ca-certificates \\
       curl \\
    && rm -rf /var/lib/apt/lists/*
USER nobody
";
        let analyzer = DockerfileAnalyzer;
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);
        analyzer.check_logic(src, &mut diags);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn supports_multistage_aliases_and_scratch_final_stage() {
        let src = "\
FROM rust:1.85-slim AS builder
RUN echo build
FROM scratch
COPY --from=builder /app /app
";
        let analyzer = DockerfileAnalyzer;
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);
        analyzer.check_logic(src, &mut diags);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn flags_apt_issues_add_unpinned_and_root_user() {
        let src = "\
FROM ubuntu:latest
RUN apt-get install curl
ADD app.py /app/app.py
";
        let analyzer = DockerfileAnalyzer;
        let mut diags = Vec::new();
        analyzer.check_logic(src, &mut diags);
        let ids: Vec<&str> = diags.iter().map(|d| d.id.as_str()).collect();
        assert!(ids.contains(&"docker_unpinned_base_image"));
        assert!(ids.contains(&"docker_apt_cache_bloat"));
        assert!(ids.contains(&"docker_apt_missing_y"));
        assert!(ids.contains(&"docker_add_instead_of_copy"));
        assert!(ids.contains(&"docker_runs_as_root"));
    }
}
