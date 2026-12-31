use std::collections::HashSet;
use std::path::Path;

use crate::analyzer::ConfigAnalyzer;
use crate::model::{
    ConfigFormat, Diagnostic, FixSafety, Remediation, Severity, Span, Stage, TextEdit,
};

const COMPOSE_TOP_KEYS: &[&str] = &[
    "name", "version", "services", "networks", "volumes", "configs", "secrets", "include",
];

const COMPOSE_SERVICE_KEYS: &[&str] = &[
    "image",
    "build",
    "command",
    "entrypoint",
    "environment",
    "env_file",
    "ports",
    "expose",
    "volumes",
    "networks",
    "depends_on",
    "restart",
    "healthcheck",
    "labels",
    "logging",
    "user",
    "working_dir",
    "container_name",
    "hostname",
    "privileged",
    "read_only",
    "cap_add",
    "cap_drop",
    "security_opt",
    "deploy",
    "profiles",
    "extra_hosts",
    "stop_signal",
    "stop_grace_period",
    "stdin_open",
    "tty",
    "init",
    "platform",
    "pull_policy",
];

const K8S_TOP_KEYS: &[&str] = &[
    "apiVersion",
    "kind",
    "metadata",
    "spec",
    "data",
    "stringData",
    "rules",
    "subjects",
    "roleRef",
    "status",
];

const K8S_SPEC_KEYS: &[&str] = &[
    "replicas",
    "selector",
    "template",
    "strategy",
    "containers",
    "initContainers",
    "volumes",
    "volumeMounts",
    "serviceAccountName",
    "restartPolicy",
    "securityContext",
    "image",
    "imagePullPolicy",
    "command",
    "args",
    "env",
    "envFrom",
    "ports",
    "resources",
    "livenessProbe",
    "readinessProbe",
    "startupProbe",
    "nodeSelector",
    "tolerations",
    "affinity",
    "ingressClassName",
    "rules",
    "tls",
    "type",
];

const GHA_TOP_KEYS: &[&str] = &[
    "name",
    "run-name",
    "on",
    "permissions",
    "env",
    "defaults",
    "concurrency",
    "jobs",
];

const GHA_JOB_KEYS: &[&str] = &[
    "name",
    "permissions",
    "needs",
    "if",
    "runs-on",
    "environment",
    "concurrency",
    "outputs",
    "env",
    "defaults",
    "steps",
    "timeout-minutes",
    "strategy",
    "continue-on-error",
    "container",
    "services",
    "uses",
    "with",
    "secrets",
];

const GHA_STEP_KEYS: &[&str] = &[
    "id",
    "if",
    "name",
    "uses",
    "run",
    "working-directory",
    "shell",
    "with",
    "env",
    "continue-on-error",
    "timeout-minutes",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum YamlDialect {
    Compose,
    Kubernetes,
    GitHubActions,
    Generic,
}

#[derive(Default)]
struct ScopeFrame {
    indent: usize,
    seen_keys: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndentKind {
    Container,
    Scalar,
    SequenceItem {
        content_indent: Option<usize>,
        is_scalar_item: bool,
    },
}

#[derive(Debug, Clone, Copy)]
struct IndentFrame {
    indent: usize,
    kind: IndentKind,
}

#[derive(Default)]
struct IndentTracker {
    frames: Vec<IndentFrame>,
    base_step: Option<usize>,
}

struct SameIndentLine<'a> {
    indent: usize,
    indent_span: Span,
    content: &'a str,
    is_seq: bool,
    mapping: Option<&'a MappingLine<'a>>,
}

struct MappingLine<'a> {
    key: &'a str,
    key_span: Span,
    value: &'a str,
    is_list_item: bool,
}

#[derive(Default)]
pub struct YamlAnalyzer {
    dialect_hint: Option<YamlDialect>,
}

impl YamlAnalyzer {
    pub fn for_path(path: &Path) -> Self {
        let lower = path
            .to_string_lossy()
            .to_ascii_lowercase()
            .replace('\\', "/");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let hint = if lower.contains(".github/workflows/") {
            Some(YamlDialect::GitHubActions)
        } else if name.contains("compose") {
            Some(YamlDialect::Compose)
        } else {
            None
        };
        Self { dialect_hint: hint }
    }
}

impl ConfigAnalyzer for YamlAnalyzer {
    fn format(&self) -> ConfigFormat {
        ConfigFormat::Yaml
    }

    fn check_syntax(&self, src: &str, out: &mut Vec<Diagnostic>) {
        let mut block_indent: Option<usize> = None;
        let mut flow_depth: isize = 0;
        let mut indent_tracker = IndentTracker::default();
        let mut scopes: Vec<ScopeFrame> = vec![ScopeFrame::default()];
        let mut offset = 0usize;

        for raw_line in src.split_inclusive('\n') {
            let line_start = offset;
            offset += raw_line.len();
            let line = raw_line
                .strip_suffix("\r\n")
                .or_else(|| raw_line.strip_suffix('\n'))
                .unwrap_or(raw_line);
            let trimmed = line.trim();

            if trimmed.is_empty() {
                continue;
            }

            let indent = leading_visual_indent(line);

            if let Some(bi) = block_indent {
                if indent > bi {
                    continue;
                }
                block_indent = None;
            }

            if trimmed == "---" || trimmed == "..." || trimmed.starts_with("--- ") {
                scopes.clear();
                scopes.push(ScopeFrame::default());
                indent_tracker.reset();
                flow_depth = 0;
                continue;
            }

            if trimmed.starts_with('#') {
                continue;
            }

            let target_tab_spaces = indent_tracker.suggest_tab_indent(line);
            check_tab_indentation(line, line_start, target_tab_spaces, out);
            check_unclosed_quote(line, line_start, out);
            check_unbalanced_brackets(line, line_start, out);
            check_missing_colon_space(line, line_start, out);

            if flow_depth == 0 {
                indent_tracker.observe_line(line, line_start, target_tab_spaces, out);
            }
            flow_depth = (flow_depth + net_flow_delta(line)).max(0);

            let stripped_ws = &line[leading_ws_bytes(line)..];
            if let Some(after_dash) = stripped_ws.strip_prefix("- ")
                && starts_block_scalar(after_dash)
            {
                block_indent = Some(indent);
            }
            let effective_indent = if stripped_ws.starts_with("- ") {
                indent + 2
            } else {
                indent
            };

            if stripped_ws.starts_with("- ") || stripped_ws == "-" {
                while scopes.last().is_some_and(|s| s.indent > indent) {
                    scopes.pop();
                }
                if let Some(top) = scopes.last_mut()
                    && top.indent == indent
                {
                    top.seen_keys.clear();
                }
                scopes.push(ScopeFrame {
                    indent: effective_indent,
                    seen_keys: HashSet::new(),
                });
            }

            if let Some(mapping) = parse_mapping_line(line, line_start) {
                let key_indent = if mapping.is_list_item {
                    effective_indent
                } else {
                    indent
                };

                while scopes.last().is_some_and(|s| s.indent > key_indent) {
                    scopes.pop();
                }
                if scopes.last().is_none_or(|s| s.indent < key_indent) {
                    scopes.push(ScopeFrame {
                        indent: key_indent,
                        seen_keys: HashSet::new(),
                    });
                }

                if let Some(frame) = scopes.last_mut()
                    && !frame.seen_keys.insert(mapping.key.to_owned())
                {
                    out.push(Diagnostic {
                        id: "yaml_duplicate_key".into(),
                        stage: Stage::Syntax,
                        severity: Severity::Error,
                        span: Some(mapping.key_span),
                        message: format!("Duplicate YAML key `{}` in the same mapping", mapping.key),
                        explanation: "Duplicate keys silently overwrite earlier values and break strict YAML parsers.".into(),
                        remediation: None,
                    });
                }

                if starts_block_scalar(mapping.value) {
                    block_indent = Some(indent);
                }
            }
        }
    }

    fn check_logic(&self, src: &str, out: &mut Vec<Diagnostic>) {
        let dialect = detect_dialect(src, self.dialect_hint);
        let mut block_indent: Option<usize> = None;
        let mut parent_stack: Vec<(usize, String)> = Vec::new();
        let mut has_api_version = false;
        let mut has_kind = false;
        let mut offset = 0usize;

        for raw_line in src.split_inclusive('\n') {
            let line_start = offset;
            offset += raw_line.len();
            let line = raw_line
                .strip_suffix("\r\n")
                .or_else(|| raw_line.strip_suffix('\n'))
                .unwrap_or(raw_line);
            let trimmed = line.trim();

            if trimmed.is_empty() {
                continue;
            }

            let indent = leading_visual_indent(line);
            if let Some(bi) = block_indent {
                if indent > bi {
                    continue;
                }
                block_indent = None;
            }

            if trimmed == "---" || trimmed == "..." || trimmed.starts_with("--- ") {
                if dialect == YamlDialect::Kubernetes {
                    emit_k8s_header_error(has_api_version, has_kind, out);
                }
                has_api_version = false;
                has_kind = false;
                parent_stack.clear();
                continue;
            }

            if trimmed.starts_with('#') {
                continue;
            }

            let Some(mapping) = parse_mapping_line(line, line_start) else {
                continue;
            };

            let key_indent = if mapping.is_list_item {
                indent + 2
            } else {
                indent
            };

            while parent_stack
                .last()
                .is_some_and(|(ind, _)| *ind >= key_indent)
            {
                parent_stack.pop();
            }

            if mapping.key == "apiVersion" && key_indent == 0 {
                has_api_version = true;
            }
            if mapping.key == "kind" && key_indent == 0 {
                has_kind = true;
            }

            if let Some(vocab) = vocabulary_for_context(dialect, key_indent, &parent_stack) {
                check_typo_key(mapping.key, mapping.key_span, vocab, dialect, out);
            }

            let val_clean = strip_inline_comment(mapping.value).trim();
            let val_unquoted = strip_quotes(val_clean);

            if matches!(dialect, YamlDialect::Compose | YamlDialect::Kubernetes) {
                if mapping.key == "image" && is_unpinned_yaml_image(val_unquoted) {
                    out.push(Diagnostic {
                        id: "yaml_unpinned_image".into(),
                        stage: Stage::Logic,
                        severity: Severity::Warning,
                        span: Some(mapping.key_span),
                        message: format!(
                            "Container image `{val_unquoted}` uses `:latest` or omits an explicit tag"
                        ),
                        explanation: "Unpinned images can silently change between deployments."
                            .into(),
                        remediation: Some(Remediation::Advice {
                            summary: "Pin the image to an explicit version tag or `@sha256:` digest".into(),
                        }),
                    });
                }

                if mapping.key == "privileged" && val_unquoted.eq_ignore_ascii_case("true") {
                    out.push(Diagnostic {
                        id: "yaml_privileged_container".into(),
                        stage: Stage::Logic,
                        severity: Severity::Warning,
                        span: Some(mapping.key_span),
                        message: "Container runs with `privileged: true`".into(),
                        explanation: "Privileged containers disable host isolation and greatly expand security blast radius.".into(),
                        remediation: Some(Remediation::Advice {
                            summary: "Drop `privileged: true` and grant only required Linux capabilities via `cap_add`".into(),
                        }),
                    });
                }
            }

            if dialect == YamlDialect::GitHubActions
                && mapping.key == "uses"
                && (val_unquoted.ends_with("@main") || val_unquoted.ends_with("@master"))
            {
                out.push(Diagnostic {
                    id: "yaml_gha_unpinned_action".into(),
                    stage: Stage::Logic,
                    severity: Severity::Warning,
                    span: Some(mapping.key_span),
                    message: format!(
                        "GitHub Action `{val_unquoted}` tracks a mutable branch instead of a tag or SHA"
                    ),
                    explanation: "Tracking `@main`/`@master` exposes CI workflows to breaking updates or supply-chain tampering.".into(),
                    remediation: Some(Remediation::Advice {
                        summary: "Pin the action to a release tag (e.g. `@v4`) or full commit SHA"
                            .into(),
                    }),
                });
            }

            if starts_block_scalar(mapping.value) {
                block_indent = Some(indent);
            } else {
                parent_stack.push((key_indent, mapping.key.to_owned()));
            }
        }

        if dialect == YamlDialect::Kubernetes {
            emit_k8s_header_error(has_api_version, has_kind, out);
        }
    }
}

fn emit_k8s_header_error(has_api_version: bool, has_kind: bool, out: &mut Vec<Diagnostic>) {
    if has_api_version && !has_kind {
        out.push(Diagnostic {
            id: "yaml_k8s_missing_header".into(),
            stage: Stage::Logic,
            severity: Severity::Error,
            span: None,
            message: "Kubernetes manifest defines `apiVersion` but is missing `kind`".into(),
            explanation: "`kubectl apply` requires both `apiVersion` and `kind` on every resource."
                .into(),
            remediation: None,
        });
    } else if has_kind && !has_api_version {
        out.push(Diagnostic {
            id: "yaml_k8s_missing_header".into(),
            stage: Stage::Logic,
            severity: Severity::Error,
            span: None,
            message: "Kubernetes manifest defines `kind` but is missing `apiVersion`".into(),
            explanation: "`kubectl apply` requires both `apiVersion` and `kind` on every resource."
                .into(),
            remediation: None,
        });
    }
}

fn detect_dialect(src: &str, hint: Option<YamlDialect>) -> YamlDialect {
    if let Some(d) = hint {
        return d;
    }

    let mut has_services = false;
    let mut has_api_version = false;
    let mut has_kind = false;
    let mut has_on = false;
    let mut has_jobs = false;

    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if leading_visual_indent(raw_line) != 0 {
            continue;
        }
        if let Some(m) = parse_mapping_line(raw_line, 0) {
            match m.key {
                "services" => has_services = true,
                "apiVersion" => has_api_version = true,
                "kind" => has_kind = true,
                "on" => has_on = true,
                "jobs" => has_jobs = true,
                _ => {}
            }
        }
    }

    if has_api_version || has_kind {
        YamlDialect::Kubernetes
    } else if has_jobs && has_on {
        YamlDialect::GitHubActions
    } else if has_services {
        YamlDialect::Compose
    } else {
        YamlDialect::Generic
    }
}

fn vocabulary_for_context(
    dialect: YamlDialect,
    key_indent: usize,
    parent_stack: &[(usize, String)],
) -> Option<&'static [&'static str]> {
    let parent = parent_stack.last().map(|(_, k)| k.as_str());
    let grandparent = if parent_stack.len() >= 2 {
        Some(parent_stack[parent_stack.len() - 2].1.as_str())
    } else {
        None
    };

    match dialect {
        YamlDialect::Compose => {
            if key_indent == 0 {
                Some(COMPOSE_TOP_KEYS)
            } else if grandparent == Some("services") {
                Some(COMPOSE_SERVICE_KEYS)
            } else {
                None
            }
        }
        YamlDialect::Kubernetes => {
            if key_indent == 0 {
                Some(K8S_TOP_KEYS)
            } else if matches!(
                parent,
                Some("spec" | "template" | "containers" | "initContainers")
            ) {
                Some(K8S_SPEC_KEYS)
            } else {
                None
            }
        }
        YamlDialect::GitHubActions => {
            if key_indent == 0 {
                Some(GHA_TOP_KEYS)
            } else if grandparent == Some("jobs") {
                Some(GHA_JOB_KEYS)
            } else if parent == Some("steps") {
                Some(GHA_STEP_KEYS)
            } else {
                None
            }
        }
        YamlDialect::Generic => None,
    }
}

fn check_typo_key(
    key: &str,
    span: Span,
    vocab: &[&'static str],
    dialect: YamlDialect,
    out: &mut Vec<Diagnostic>,
) {
    if dialect == YamlDialect::Compose && key.starts_with("x-") {
        return;
    }
    if vocab.contains(&key) {
        return;
    }

    let max_dist = if key.len() >= 6 { 2 } else { 1 };
    let best = vocab
        .iter()
        .copied()
        .map(|cand| (cand, levenshtein(key, cand)))
        .filter(|(_, dist)| *dist > 0 && *dist <= max_dist)
        .min_by_key(|(_, dist)| *dist);

    if let Some((suggested, _)) = best {
        out.push(Diagnostic {
            id: "yaml_typo_key".into(),
            stage: Stage::Logic,
            severity: Severity::Error,
            span: Some(span),
            message: format!("Unknown key `{key}` — did you mean `{suggested}`?"),
            explanation: "Misspelled DevOps YAML keys are often rejected or silently ignored."
                .into(),
            remediation: Some(Remediation::TextPatch {
                summary: format!("Replace `{key}` with `{suggested}`"),
                safety: FixSafety::Safe,
                edits: vec![TextEdit {
                    span,
                    replacement: suggested.to_owned(),
                }],
            }),
        });
    }
}

fn check_tab_indentation(
    line: &str,
    line_start: usize,
    target_spaces: Option<usize>,
    out: &mut Vec<Diagnostic>,
) {
    let lead_bytes = leading_ws_bytes(line);
    let lead = &line[..lead_bytes];
    let Some(spaces) = target_spaces else {
        return;
    };
    if !lead.contains('\t') {
        return;
    }
    let replacement = " ".repeat(spaces);
    out.push(Diagnostic {
        id: "yaml_tab_indentation".into(),
        stage: Stage::Syntax,
        severity: Severity::Error,
        span: Some(Span {
            start: line_start,
            end: line_start + lead_bytes,
        }),
        message: "Tab character used for YAML indentation".into(),
        explanation: "The YAML specification forbids tab characters in indentation.".into(),
        remediation: Some(Remediation::TextPatch {
            summary: format!("Replace leading tabs with {spaces} spaces"),
            safety: FixSafety::Safe,
            edits: vec![TextEdit {
                span: Span {
                    start: line_start,
                    end: line_start + lead_bytes,
                },
                replacement,
            }],
        }),
    });
}

fn check_unclosed_quote(line: &str, line_start: usize, out: &mut Vec<Diagnostic>) {
    let mut quote: Option<char> = None;
    let mut quote_pos = 0usize;
    let mut chars = line.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        match quote {
            None => {
                if ch == '#' && (idx == 0 || line[..idx].ends_with(char::is_whitespace)) {
                    break;
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    quote_pos = idx;
                }
            }
            Some('"') => {
                if ch == '\\' {
                    let _ = chars.next();
                } else if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                        let _ = chars.next();
                    } else {
                        quote = None;
                    }
                }
            }
            Some(_) => {}
        }
    }

    if let Some(q) = quote {
        out.push(Diagnostic {
            id: "yaml_unclosed_quote".into(),
            stage: Stage::Syntax,
            severity: Severity::Error,
            span: Some(Span {
                start: line_start + quote_pos,
                end: line_start + line.len(),
            }),
            message: format!("Unclosed quote (`{q}`) in YAML line"),
            explanation: "Quoted strings must be closed on the same line unless folded properly."
                .into(),
            remediation: None,
        });
    }
}

fn check_unbalanced_brackets(line: &str, line_start: usize, out: &mut Vec<Diagnostic>) {
    let mut stack: Vec<(char, usize)> = Vec::new();
    let mut quote: Option<char> = None;
    let mut chars = line.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        match quote {
            Some('"') => {
                if ch == '\\' {
                    let _ = chars.next();
                } else if ch == '"' {
                    quote = None;
                }
                continue;
            }
            Some('\'') => {
                if ch == '\'' {
                    if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                        let _ = chars.next();
                    } else {
                        quote = None;
                    }
                }
                continue;
            }
            Some(_) => {}
            None => {
                if ch == '#' && (idx == 0 || line[..idx].ends_with(char::is_whitespace)) {
                    break;
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    continue;
                }
            }
        }

        match ch {
            '[' | '{' => stack.push((ch, idx)),
            ']' => {
                if stack.last().is_some_and(|(open, _)| *open == '[') {
                    stack.pop();
                } else {
                    out.push(bracket_error(line_start + idx, "Unmatched closing `]`"));
                    return;
                }
            }
            '}' => {
                if stack.last().is_some_and(|(open, _)| *open == '{') {
                    stack.pop();
                } else {
                    out.push(bracket_error(line_start + idx, "Unmatched closing `}`"));
                    return;
                }
            }
            _ => {}
        }
    }

    if let Some((open, pos)) = stack.first() {
        out.push(bracket_error(
            line_start + *pos,
            &format!("Unclosed flow delimiter `{open}`"),
        ));
    }
}

fn bracket_error(start: usize, message: &str) -> Diagnostic {
    Diagnostic {
        id: "yaml_unbalanced_flow_brackets".into(),
        stage: Stage::Syntax,
        severity: Severity::Error,
        span: Some(Span {
            start,
            end: start + 1,
        }),
        message: message.to_owned(),
        explanation:
            "Flow-style YAML sequences `[...]` and mappings `{...}` must have matching delimiters."
                .into(),
        remediation: None,
    }
}

impl IndentTracker {
    fn reset(&mut self) {
        self.frames.clear();
        self.base_step = None;
    }

    fn suggest_tab_indent(&self, line: &str) -> Option<usize> {
        let lead_bytes = leading_ws_bytes(line);
        let lead = &line[..lead_bytes];
        if !lead.contains('\t') {
            return None;
        }
        let naive = leading_visual_indent(line);
        let step = self.base_step.unwrap_or(2);
        let expected = match self.frames.last().map(|f| (f.indent, f.kind)) {
            None => 0,
            Some((ind, IndentKind::Container)) => ind + step,
            Some((ind, IndentKind::Scalar)) => ind,
            Some((
                ind,
                IndentKind::SequenceItem {
                    is_scalar_item: true,
                    ..
                },
            )) => ind,
            Some((
                _,
                IndentKind::SequenceItem {
                    content_indent: Some(ci),
                    is_scalar_item: false,
                },
            )) => ci,
            Some((
                ind,
                IndentKind::SequenceItem {
                    content_indent: None,
                    is_scalar_item: false,
                },
            )) => ind + step,
        };
        Some(naive.max(expected))
    }

    fn observe_line(
        &mut self,
        line: &str,
        line_start: usize,
        tab_resolved_indent: Option<usize>,
        out: &mut Vec<Diagnostic>,
    ) {
        let lead_bytes = leading_ws_bytes(line);
        if let Some(resolved) = tab_resolved_indent {
            let content = &line[lead_bytes..];
            let is_seq = content == "-" || content.starts_with("- ");
            let mapping = parse_mapping_line(line, line_start);
            if self.frames.last().is_some_and(|f| f.indent == resolved) && !is_seq {
                self.frames.pop();
            }
            self.push_line_frames(resolved, content, is_seq, mapping.as_ref());
            return;
        }

        let indent = lead_bytes;
        let indent_span = Span {
            start: line_start,
            end: line_start + indent,
        };
        let content = &line[indent..];
        let is_seq = content == "-" || content.starts_with("- ");
        let mapping = parse_mapping_line(line, line_start);
        let missing_colon_map = mapping.is_none() && !is_seq && has_missing_colon_key(content);
        let is_structured = is_seq || mapping.is_some() || missing_colon_map;

        let is_container_mapping = mapping.as_ref().is_some_and(|m| {
            let clean_val = strip_inline_comment(m.value).trim();
            clean_val.is_empty()
        });
        let is_leaf_line = !is_container_mapping && !is_seq;

        let Some(prev_top) = self.frames.last().copied() else {
            if indent > 0 {
                let remediation = if is_leaf_line {
                    Some(make_indent_patch(indent_span, 0))
                } else {
                    Some(Remediation::Advice {
                        summary: "Remove leading spaces so top-level YAML starts at column 0"
                            .into(),
                    })
                };
                out.push(Diagnostic {
                    id: "yaml_indentation_mismatch".into(),
                    stage: Stage::Syntax,
                    severity: Severity::Error,
                    span: Some(indent_span),
                    message: format!(
                        "Top-level YAML line starts with {indent} space(s) instead of 0"
                    ),
                    explanation: "The root block of a YAML document should start without leading indentation.".into(),
                    remediation,
                });
                let logical_indent = if is_leaf_line { 0 } else { indent };
                self.push_line_frames(logical_indent, content, is_seq, mapping.as_ref());
            } else {
                self.push_line_frames(0, content, is_seq, mapping.as_ref());
            }
            return;
        };

        if indent < prev_top.indent {
            let mut just_above = prev_top.indent;
            while let Some(top) = self.frames.last() {
                if top.indent > indent {
                    just_above = top.indent;
                    self.frames.pop();
                } else {
                    break;
                }
            }

            if !is_seq {
                while self.frames.last().is_some_and(|f| {
                    f.indent == indent && matches!(f.kind, IndentKind::SequenceItem { .. })
                }) {
                    self.frames.pop();
                }
            }

            if let Some(top) = self.frames.last().copied()
                && top.indent == indent
            {
                self.apply_same_indent(
                    SameIndentLine {
                        indent,
                        indent_span,
                        content,
                        is_seq,
                        mapping: mapping.as_ref(),
                    },
                    top.kind,
                    out,
                );
                return;
            }

            let lower = self.frames.last().map_or(0, |f| f.indent);
            let dist_lower = indent.abs_diff(lower);
            let dist_above = just_above.abs_diff(indent);
            let remediation = if is_leaf_line && dist_above == 1 && dist_lower >= 3 {
                Some(make_indent_patch(indent_span, just_above))
            } else if is_leaf_line && dist_lower == 1 && dist_above >= 3 {
                Some(make_indent_patch(indent_span, lower))
            } else {
                Some(Remediation::Advice {
                    summary: format!("Align indentation to {lower} or {just_above} spaces"),
                })
            };

            out.push(Diagnostic {
                id: "yaml_indentation_mismatch".into(),
                stage: Stage::Syntax,
                severity: Severity::Error,
                span: Some(indent_span),
                message: format!(
                    "Indentation mismatch: found {indent} space(s), expected {lower} or {just_above} space(s)"
                ),
                explanation: "De-indented YAML lines must align exactly with an enclosing parent block.".into(),
                remediation,
            });

            if !is_leaf_line {
                self.push_line_frames(indent, content, is_seq, mapping.as_ref());
            }
            return;
        }

        if indent == prev_top.indent {
            self.apply_same_indent(
                SameIndentLine {
                    indent,
                    indent_span,
                    content,
                    is_seq,
                    mapping: mapping.as_ref(),
                },
                prev_top.kind,
                out,
            );
            return;
        }

        match prev_top.kind {
            IndentKind::Scalar
            | IndentKind::SequenceItem {
                is_scalar_item: true,
                ..
            } => {
                if !is_structured {
                    return;
                }
                let expected = prev_top.indent;
                let can_safe_fix = (is_leaf_line
                    || (is_seq && is_scalar_sequence_line(content, mapping.as_ref())))
                    && indent == expected + 1;
                let remediation = if can_safe_fix {
                    Some(make_indent_patch(indent_span, expected))
                } else {
                    Some(Remediation::Advice {
                        summary: format!(
                            "Align with sibling at {expected} space(s), or remove the inline value on the parent line"
                        ),
                    })
                };
                out.push(Diagnostic {
                    id: "yaml_unexpected_indent".into(),
                    stage: Stage::Syntax,
                    severity: Severity::Error,
                    span: Some(indent_span),
                    message: format!(
                        "Unexpected indentation: found {indent} space(s) under a line that already has a value (expected {expected} space(s))"
                    ),
                    explanation: "A YAML key or list item with an inline value cannot have indented child keys or list items underneath it.".into(),
                    remediation,
                });
                if !can_safe_fix && !is_leaf_line {
                    self.push_line_frames(indent, content, is_seq, mapping.as_ref());
                }
            }
            IndentKind::SequenceItem {
                content_indent: None,
                is_scalar_item: false,
            } => {
                let delta = indent - prev_top.indent;
                if !delta.is_multiple_of(2) {
                    let expected = prev_top.indent + self.base_step.unwrap_or(2);
                    out.push(Diagnostic {
                        id: "yaml_indentation_mismatch".into(),
                        stage: Stage::Syntax,
                        severity: Severity::Error,
                        span: Some(indent_span),
                        message: format!(
                            "Odd indentation under `-`: found {indent} space(s), expected {expected} space(s)"
                        ),
                        explanation: "Indented content under a bare `-` list item should use a consistent even space step.".into(),
                        remediation: Some(Remediation::Advice {
                            summary: format!("Indent to {expected} spaces"),
                        }),
                    });
                }
                if let Some(last) = self.frames.last_mut() {
                    last.kind = IndentKind::SequenceItem {
                        content_indent: Some(indent),
                        is_scalar_item: false,
                    };
                }
                self.push_non_seq_frame(indent, is_container_mapping);
            }
            IndentKind::SequenceItem {
                content_indent: Some(ci),
                is_scalar_item: false,
            } => {
                out.push(Diagnostic {
                    id: "yaml_indentation_mismatch".into(),
                    stage: Stage::Syntax,
                    severity: Severity::Error,
                    span: Some(indent_span),
                    message: format!(
                        "Indentation mismatch inside list item: found {indent} space(s), expected {ci} space(s)"
                    ),
                    explanation: "All keys inside the same YAML list item must start at the same column.".into(),
                    remediation: if is_leaf_line {
                        Some(make_indent_patch(indent_span, ci))
                    } else {
                        Some(Remediation::Advice {
                            summary: format!("Align key to {ci} spaces"),
                        })
                    },
                });
            }
            IndentKind::Container => {
                let delta = indent - prev_top.indent;
                if is_seq {
                    if !delta.is_multiple_of(2) {
                        let step = self.base_step.unwrap_or(2);
                        let expected = prev_top.indent + step;
                        let scalar_seq = is_scalar_sequence_line(content, mapping.as_ref());
                        let remediation = if scalar_seq {
                            Some(make_indent_patch(indent_span, expected))
                        } else {
                            Some(Remediation::Advice {
                                summary: format!("Indent list item `-` to {expected} spaces"),
                            })
                        };
                        out.push(Diagnostic {
                            id: "yaml_indentation_mismatch".into(),
                            stage: Stage::Syntax,
                            severity: Severity::Error,
                            span: Some(indent_span),
                            message: format!(
                                "Odd list indentation: found {indent} space(s) (+{delta} from parent), expected {expected} space(s)"
                            ),
                            explanation: "YAML list items should use a consistent even indentation step (such as 2 spaces).".into(),
                            remediation,
                        });
                        let logical_indent = if scalar_seq { expected } else { indent };
                        self.push_line_frames(logical_indent, content, true, mapping.as_ref());
                    } else {
                        if self.base_step.is_none() && (delta == 2 || delta == 4) {
                            self.base_step = Some(delta);
                        }
                        self.push_line_frames(indent, content, true, mapping.as_ref());
                    }
                } else if let Some(step) = self.base_step {
                    let expected = prev_top.indent + step;
                    if delta != step {
                        let remediation = if is_leaf_line {
                            Some(make_indent_patch(indent_span, expected))
                        } else {
                            Some(Remediation::Advice {
                                summary: format!(
                                    "Indent block by {step} spaces to {expected} spaces"
                                ),
                            })
                        };
                        out.push(Diagnostic {
                            id: "yaml_indentation_mismatch".into(),
                            stage: Stage::Syntax,
                            severity: Severity::Error,
                            span: Some(indent_span),
                            message: format!(
                                "Inconsistent indentation: found {indent} space(s) (+{delta} from parent), expected {expected} space(s) (+{step} step)"
                            ),
                            explanation: "All nested YAML blocks in a file should use a consistent space step.".into(),
                            remediation,
                        });
                        let logical_indent = if is_leaf_line { expected } else { indent };
                        self.push_non_seq_frame(logical_indent, is_container_mapping);
                    } else {
                        self.push_non_seq_frame(indent, is_container_mapping);
                    }
                } else if delta == 2 || delta == 4 {
                    self.base_step = Some(delta);
                    self.push_non_seq_frame(indent, is_container_mapping);
                } else {
                    let expected = prev_top.indent + 2;
                    let remediation = if is_leaf_line {
                        Some(make_indent_patch(indent_span, expected))
                    } else {
                        Some(Remediation::Advice {
                            summary: format!(
                                "Use standard 2-space indentation ({expected} spaces)"
                            ),
                        })
                    };
                    out.push(Diagnostic {
                        id: "yaml_indentation_mismatch".into(),
                        stage: Stage::Syntax,
                        severity: Severity::Error,
                        span: Some(indent_span),
                        message: format!(
                            "Odd indentation step: found {indent} space(s) (+{delta} from parent), expected {expected} space(s)"
                        ),
                        explanation: "Standard YAML files indent nested keys by 2 spaces (or 4 spaces consistently).".into(),
                        remediation,
                    });
                    let logical_indent = if is_leaf_line { expected } else { indent };
                    self.push_non_seq_frame(logical_indent, is_container_mapping);
                }
            }
        }
    }

    fn apply_same_indent(
        &mut self,
        line: SameIndentLine<'_>,
        top_kind: IndentKind,
        out: &mut Vec<Diagnostic>,
    ) {
        if line.is_seq {
            match top_kind {
                IndentKind::SequenceItem { .. } => {
                    self.frames.pop();
                    self.push_line_frames(line.indent, line.content, true, line.mapping);
                }
                IndentKind::Container => {
                    self.push_line_frames(line.indent, line.content, true, line.mapping);
                }
                IndentKind::Scalar => {
                    out.push(Diagnostic {
                        id: "yaml_indentation_mismatch".into(),
                        stage: Stage::Syntax,
                        severity: Severity::Error,
                        span: Some(line.indent_span),
                        message: format!(
                            "List item `-` at {} space(s) cannot align with a sibling `key: value` mapping",
                            line.indent
                        ),
                        explanation: "A YAML sequence `-` must live under a parent key without an inline value.".into(),
                        remediation: None,
                    });
                }
            }
        } else {
            while self.frames.last().is_some_and(|f| {
                f.indent == line.indent && matches!(f.kind, IndentKind::SequenceItem { .. })
            }) {
                self.frames.pop();
            }
            let is_container = line
                .mapping
                .is_some_and(|m| strip_inline_comment(m.value).trim().is_empty());
            if self.frames.last().is_some_and(|f| f.indent == line.indent) {
                self.frames.pop();
            }
            self.push_non_seq_frame(line.indent, is_container);
        }
    }

    fn push_line_frames(
        &mut self,
        indent: usize,
        content: &str,
        is_seq: bool,
        mapping: Option<&MappingLine<'_>>,
    ) {
        if !is_seq {
            let is_container =
                mapping.is_some_and(|m| strip_inline_comment(m.value).trim().is_empty());
            self.push_non_seq_frame(indent, is_container);
            return;
        }

        if content == "-" {
            self.frames.push(IndentFrame {
                indent,
                kind: IndentKind::SequenceItem {
                    content_indent: None,
                    is_scalar_item: false,
                },
            });
            return;
        }

        let after_dash = &content[2..];
        let extra_ws = leading_ws_bytes(after_dash);
        let content_col = indent + 2 + extra_ws;

        if let Some(m) = mapping {
            self.frames.push(IndentFrame {
                indent,
                kind: IndentKind::SequenceItem {
                    content_indent: Some(content_col),
                    is_scalar_item: false,
                },
            });
            let clean_val = strip_inline_comment(m.value).trim();
            let is_container = clean_val.is_empty();
            self.push_non_seq_frame(content_col, is_container);
        } else {
            let trimmed_after = after_dash.trim_start();
            let is_nested_seq = trimmed_after == "-" || trimmed_after.starts_with("- ");
            self.frames.push(IndentFrame {
                indent,
                kind: IndentKind::SequenceItem {
                    content_indent: None,
                    is_scalar_item: !is_nested_seq,
                },
            });
        }
    }

    fn push_non_seq_frame(&mut self, indent: usize, is_container: bool) {
        self.frames.push(IndentFrame {
            indent,
            kind: if is_container {
                IndentKind::Container
            } else {
                IndentKind::Scalar
            },
        });
    }
}

fn is_scalar_sequence_line(content: &str, mapping: Option<&MappingLine<'_>>) -> bool {
    if content == "-" || mapping.is_some() {
        return false;
    }
    if let Some(after_dash) = content.strip_prefix("- ") {
        let trimmed = after_dash.trim_start();
        return trimmed != "-" && !trimmed.starts_with("- ") && !starts_block_scalar(trimmed);
    }
    false
}

fn has_missing_colon_key(content: &str) -> bool {
    if content.is_empty()
        || content.starts_with('#')
        || content.starts_with("- ")
        || content.starts_with('"')
        || content.starts_with('\'')
        || content.starts_with('{')
        || content.starts_with('[')
    {
        return false;
    }
    let stripped = strip_inline_comment(content).trim_end();
    if stripped.contains(": ") || stripped.ends_with(':') || stripped.contains("://") {
        return false;
    }
    let Some(colon_pos) = stripped.find(':') else {
        return false;
    };
    let key = &stripped[..colon_pos];
    let val = &stripped[colon_pos + 1..];
    !key.is_empty()
        && !val.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn make_indent_patch(span: Span, target_spaces: usize) -> Remediation {
    Remediation::TextPatch {
        summary: format!("Adjust indentation to {target_spaces} space(s)"),
        safety: FixSafety::Safe,
        edits: vec![TextEdit {
            span,
            replacement: " ".repeat(target_spaces),
        }],
    }
}

fn net_flow_delta(line: &str) -> isize {
    let mut delta = 0isize;
    let mut quote: Option<char> = None;
    let mut chars = line.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        match quote {
            Some('"') => {
                if ch == '\\' {
                    let _ = chars.next();
                } else if ch == '"' {
                    quote = None;
                }
                continue;
            }
            Some('\'') => {
                if ch == '\'' {
                    if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                        let _ = chars.next();
                    } else {
                        quote = None;
                    }
                }
                continue;
            }
            Some(_) => {}
            None => {
                if ch == '#' && (idx == 0 || line[..idx].ends_with(char::is_whitespace)) {
                    break;
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    continue;
                }
            }
        }
        match ch {
            '[' | '{' => delta += 1,
            ']' | '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn check_missing_colon_space(line: &str, line_start: usize, out: &mut Vec<Diagnostic>) {
    let lead = leading_ws_bytes(line);
    let content = &line[lead..];
    if content.is_empty()
        || content.starts_with('#')
        || content.starts_with("- ")
        || content.starts_with('"')
        || content.starts_with('\'')
        || content.starts_with('{')
        || content.starts_with('[')
    {
        return;
    }

    let stripped = strip_inline_comment(content).trim_end();
    if stripped.contains(": ") || stripped.ends_with(':') {
        return;
    }
    if stripped.contains("://") {
        return;
    }

    let Some(colon_pos) = stripped.find(':') else {
        return;
    };
    let key = &stripped[..colon_pos];
    let val = &stripped[colon_pos + 1..];
    if key.is_empty() || val.is_empty() {
        return;
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return;
    }
    if key.bytes().all(|b| b.is_ascii_digit()) && val.bytes().all(|b| b.is_ascii_digit()) {
        return;
    }

    let abs_pos = line_start + lead + colon_pos;
    out.push(Diagnostic {
        id: "yaml_missing_colon_space".into(),
        stage: Stage::Syntax,
        severity: Severity::Error,
        span: Some(Span {
            start: abs_pos,
            end: abs_pos + 1,
        }),
        message: format!("Missing space after `:` in mapping `{key}:...`"),
        explanation: "YAML requires whitespace after `:` to separate a mapping key from its value."
            .into(),
        remediation: Some(Remediation::TextPatch {
            summary: format!("Insert space after `{key}:`"),
            safety: FixSafety::Safe,
            edits: vec![TextEdit {
                span: Span {
                    start: abs_pos + 1,
                    end: abs_pos + 1,
                },
                replacement: " ".into(),
            }],
        }),
    });
}

fn parse_mapping_line(line: &str, line_start: usize) -> Option<MappingLine<'_>> {
    let lead = leading_ws_bytes(line);
    let mut rel = lead;
    let mut is_list_item = false;
    let mut rest = &line[lead..];

    if let Some(after_dash) = rest.strip_prefix("- ") {
        is_list_item = true;
        rel += 2;
        let inner_lead = leading_ws_bytes(after_dash);
        rel += inner_lead;
        rest = &after_dash[inner_lead..];
    }

    if rest.is_empty()
        || rest.starts_with('#')
        || rest.starts_with('"')
        || rest.starts_with('\'')
        || rest.starts_with('{')
        || rest.starts_with('[')
    {
        return None;
    }

    let colon_idx = find_mapping_colon(rest)?;
    let key = &rest[..colon_idx];
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'/')
    {
        return None;
    }
    let value = rest[colon_idx + 1..].trim_start();
    Some(MappingLine {
        key,
        key_span: Span {
            start: line_start + rel,
            end: line_start + rel + colon_idx,
        },
        value,
        is_list_item,
    })
}

fn find_mapping_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let next = bytes.get(i + 1);
            if next.is_none() || next.is_some_and(|&c| c == b' ' || c == b'\t') {
                return Some(i);
            }
            return None;
        }
        if b == b' ' || b == b'\t' {
            return None;
        }
    }
    None
}

fn starts_block_scalar(value: &str) -> bool {
    let trimmed = strip_inline_comment(value).trim();
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    trimmed[1..]
        .chars()
        .all(|c| c == '-' || c == '+' || c.is_ascii_digit())
}

fn strip_inline_comment(s: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut chars = s.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match quote {
            Some('"') => {
                if ch == '\\' {
                    let _ = chars.next();
                } else if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                        let _ = chars.next();
                    } else {
                        quote = None;
                    }
                }
            }
            Some(_) => {}
            None => {
                if ch == '#' && (idx == 0 || s[..idx].ends_with(char::is_whitespace)) {
                    return &s[..idx];
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                }
            }
        }
    }
    s
}

fn strip_quotes(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

fn is_unpinned_yaml_image(image: &str) -> bool {
    if image.is_empty()
        || image.contains("${")
        || image.contains("{{")
        || image.contains("@sha256:")
    {
        return false;
    }
    let last_segment = image.rsplit('/').next().unwrap_or(image);
    match last_segment.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag.eq_ignore_ascii_case("latest"),
    }
}

fn leading_ws_bytes(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

fn leading_visual_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 2 } else { 1 })
        .sum()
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
    use std::path::Path;

    use super::YamlAnalyzer;
    use crate::analyzer::ConfigAnalyzer;
    use crate::patch::apply_safe_fixes;

    #[test]
    fn detects_and_fixes_tabs_and_compose_typo() {
        let src = "\
services:
  api:
\timage: nginx:1.27
    enviroment:
      FOO: bar
";
        let analyzer = YamlAnalyzer::for_path(Path::new("compose.yml"));
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);
        analyzer.check_logic(src, &mut diags);

        assert!(diags.iter().any(|d| d.id == "yaml_tab_indentation"));
        assert!(diags.iter().any(|d| d.id == "yaml_typo_key"));

        let (patched, applied) = apply_safe_fixes(src, &diags);
        assert_eq!(applied, 2);
        assert!(patched.contains("\n    image: nginx:1.27"));
        assert!(patched.contains("environment:"));
    }

    #[test]
    fn detects_duplicate_keys_without_false_positiving_across_docs_or_lists() {
        let src = "\
apiVersion: v1
kind: ConfigMap
metadata:
  name: first
  name: second
---
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: nginx:1.27
    - name: sidecar
      image: busybox:1.36
";
        let analyzer = YamlAnalyzer::default();
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);
        let dupes: Vec<_> = diags
            .iter()
            .filter(|d| d.id == "yaml_duplicate_key")
            .collect();
        assert_eq!(dupes.len(), 1);
        assert!(dupes[0].message.contains("`name`"));
    }

    #[test]
    fn ignores_shell_syntax_inside_block_scalars() {
        let src = "\
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Check
        run: |
          if [ -f foo ]; then
            echo \"it's ok
          fi
";
        let analyzer = YamlAnalyzer::for_path(Path::new(".github/workflows/ci.yml"));
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);
        analyzer.check_logic(src, &mut diags);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn flags_syntax_and_devops_logic_issues() {
        let src = "\
services:
  web:
    image: nginx:latest
    privileged: true
    ports:8080
    note: \"unclosed
";
        let analyzer = YamlAnalyzer::for_path(Path::new("docker-compose.yml"));
        let mut diags = Vec::new();
        analyzer.check_syntax(src, &mut diags);
        analyzer.check_logic(src, &mut diags);
        let ids: Vec<&str> = diags.iter().map(|d| d.id.as_str()).collect();
        assert!(ids.contains(&"yaml_missing_colon_space"));
        assert!(ids.contains(&"yaml_unclosed_quote"));
        assert!(ids.contains(&"yaml_unpinned_image"));
        assert!(ids.contains(&"yaml_privileged_container"));

        let gha = "\
name: Deploy
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
";
        let mut gha_diags = Vec::new();
        YamlAnalyzer::for_path(Path::new(".github/workflows/deploy.yml"))
            .check_logic(gha, &mut gha_diags);
        assert!(gha_diags.iter().any(|d| d.id == "yaml_gha_unpinned_action"));
    }

    #[test]
    fn detects_and_fixes_indentation_spacing_mismatches() {
        let extra_space_under_scalar = "\
services:
  api:
    image: nginx:1.27
     restart: always
    ports:
      - \"8080:80\"
       - \"9090:90\"
";
        let analyzer = YamlAnalyzer::for_path(Path::new("compose.yml"));
        let mut diags = Vec::new();
        analyzer.check_syntax(extra_space_under_scalar, &mut diags);
        assert_eq!(
            diags
                .iter()
                .filter(|d| d.id == "yaml_unexpected_indent")
                .count(),
            2
        );
        let (patched, applied) = apply_safe_fixes(extra_space_under_scalar, &diags);
        assert_eq!(applied, 2);
        assert_eq!(
            patched,
            "\
services:
  api:
    image: nginx:1.27
    restart: always
    ports:
      - \"8080:80\"
      - \"9090:90\"
"
        );

        let odd_first_child = "\
services:
  api:
     image: nginx:1.27
    restart: always
";
        let mut odd_diags = Vec::new();
        analyzer.check_syntax(odd_first_child, &mut odd_diags);
        assert_eq!(odd_diags.len(), 1);
        assert_eq!(odd_diags[0].id, "yaml_indentation_mismatch");
        let (odd_patched, odd_applied) = apply_safe_fixes(odd_first_child, &odd_diags);
        assert_eq!(odd_applied, 1);
        assert!(odd_patched.contains("    image: nginx:1.27\n    restart: always\n"));

        let orphan_deindent = "\
services:
  api:
    image: nginx:1.27
   restart: always
";
        let mut deindent_diags = Vec::new();
        analyzer.check_syntax(orphan_deindent, &mut deindent_diags);
        assert_eq!(deindent_diags.len(), 1);
        assert_eq!(deindent_diags[0].id, "yaml_indentation_mismatch");
        assert!(deindent_diags[0].message.contains("expected 2 or 4"));
    }

    #[test]
    fn allows_dash_aligned_lists_and_consistent_four_space_yaml() {
        let k8s_dash_aligned = "\
apiVersion: v1
kind: Pod
spec:
  containers:
  - name: app
    image: nginx:1.27
  volumes:
  - name: cache
    emptyDir: {}
";
        let analyzer = YamlAnalyzer::default();
        let mut diags = Vec::new();
        analyzer.check_syntax(k8s_dash_aligned, &mut diags);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");

        let four_space = "\
services:
    api:
        image: nginx:1.27
        ports:
            - \"8080:80\"
";
        let mut four_diags = Vec::new();
        analyzer.check_syntax(four_space, &mut four_diags);
        assert!(
            four_diags.is_empty(),
            "unexpected diagnostics: {four_diags:?}"
        );
    }
}
