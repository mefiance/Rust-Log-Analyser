use crate::model::{Diagnostic, FixSafety, Remediation, Severity, Span, Stage, TextEdit};

const PEM_HEADERS: &[&str] = &[
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
];

const GITHUB_PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];
const SLACK_PREFIXES: &[&str] = &["xoxb-", "xoxp-", "xoxa-", "xoxs-"];

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "private_key",
    "client_secret",
];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "example",
    "changeme",
    "placeholder",
    "dummy",
    "your_",
    "your-",
    "test",
    "***",
    "xxx",
    "redacted",
    "replace_me",
];

pub fn check_common_hygiene(src: &str, out: &mut Vec<Diagnostic>) {
    check_crlf(src, out);
    check_missing_eof_newline(src, out);
    check_trailing_whitespace(src, out);
    check_hardcoded_secrets(src, out);
}

fn check_crlf(src: &str, out: &mut Vec<Diagnostic>) {
    let mut edits = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\r' && bytes[i + 1] == b'\n' {
            edits.push(TextEdit {
                span: Span {
                    start: i,
                    end: i + 2,
                },
                replacement: "\n".into(),
            });
            i += 2;
        } else {
            i += 1;
        }
    }

    if let Some(first) = edits.first() {
        let count = edits.len();
        let first_span = first.span;
        out.push(Diagnostic {
            id: "hygiene_crlf_line_endings".into(),
            stage: Stage::Hygiene,
            severity: Severity::Error,
            span: Some(first_span),
            message: format!("Windows CRLF (`\\r\\n`) line endings detected ({count} line(s))"),
            explanation:
                "Linux containers, shell scripts, and config parsers often break on trailing `\\r`."
                    .into(),
            remediation: Some(Remediation::TextPatch {
                summary: format!("Convert {count} CRLF line ending(s) to LF"),
                safety: FixSafety::Safe,
                edits,
            }),
        });
    }
}

fn check_missing_eof_newline(src: &str, out: &mut Vec<Diagnostic>) {
    if !src.is_empty() && !src.ends_with('\n') {
        let end = src.len();
        out.push(Diagnostic {
            id: "hygiene_missing_eof_newline".into(),
            stage: Stage::Hygiene,
            severity: Severity::Warning,
            span: Some(Span { start: end, end }),
            message: "Missing trailing newline at end of file".into(),
            explanation: "POSIX tools, diffs, and config parsers expect files to end with `\\n`."
                .into(),
            remediation: Some(Remediation::TextPatch {
                summary: "Append trailing newline".into(),
                safety: FixSafety::Safe,
                edits: vec![TextEdit {
                    span: Span { start: end, end },
                    replacement: "\n".into(),
                }],
            }),
        });
    }
}

fn check_trailing_whitespace(src: &str, out: &mut Vec<Diagnostic>) {
    let mut edits = Vec::new();
    let mut offset = 0usize;

    for raw_line in src.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();

        let body = raw_line
            .strip_suffix("\r\n")
            .or_else(|| raw_line.strip_suffix('\n'))
            .unwrap_or(raw_line);
        let trimmed = body.trim_end_matches([' ', '\t']);
        if trimmed.len() < body.len() {
            edits.push(TextEdit {
                span: Span {
                    start: line_start + trimmed.len(),
                    end: line_start + body.len(),
                },
                replacement: String::new(),
            });
        }
    }

    if let Some(first) = edits.first() {
        let count = edits.len();
        let first_span = first.span;
        out.push(Diagnostic {
            id: "hygiene_trailing_whitespace".into(),
            stage: Stage::Hygiene,
            severity: Severity::Warning,
            span: Some(first_span),
            message: format!("Trailing whitespace found on {count} line(s)"),
            explanation: "Trailing spaces create noisy diffs and can alter YAML scalar values."
                .into(),
            remediation: Some(Remediation::TextPatch {
                summary: format!("Remove trailing whitespace on {count} line(s)"),
                safety: FixSafety::Safe,
                edits,
            }),
        });
    }
}

fn check_hardcoded_secrets(src: &str, out: &mut Vec<Diagnostic>) {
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

        if let Some(header) = PEM_HEADERS.iter().find(|h| trimmed.contains(**h)) {
            let start = line_start + line.find(header).unwrap_or(0);
            out.push(Diagnostic {
                id: "hygiene_hardcoded_secret".into(),
                stage: Stage::Logic,
                severity: Severity::Critical,
                span: Some(Span {
                    start,
                    end: start + header.len(),
                }),
                message: "Hardcoded private key PEM block detected".into(),
                explanation: "Committed private keys should be rotated immediately and loaded from a secret store.".into(),
                remediation: None,
            });
            continue;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        if has_aws_access_key(trimmed) {
            out.push(secret_diagnostic(
                line_start,
                line.len(),
                "Potential hardcoded AWS access key ID detected",
            ));
            continue;
        }

        if has_prefixed_token(trimmed, GITHUB_PREFIXES, 20) {
            out.push(secret_diagnostic(
                line_start,
                line.len(),
                "Potential hardcoded GitHub token detected",
            ));
            continue;
        }

        if has_prefixed_token(trimmed, SLACK_PREFIXES, 12) {
            out.push(secret_diagnostic(
                line_start,
                line.len(),
                "Potential hardcoded Slack token detected",
            ));
            continue;
        }

        if let Some(key_name) = detect_sensitive_assignment(trimmed) {
            out.push(secret_diagnostic(
                line_start,
                line.len(),
                &format!("Potential hardcoded secret assigned to `{key_name}`"),
            ));
        }
    }
}

fn secret_diagnostic(line_start: usize, line_len: usize, message: &str) -> Diagnostic {
    Diagnostic {
        id: "hygiene_hardcoded_secret".into(),
        stage: Stage::Logic,
        severity: Severity::Critical,
        span: Some(Span {
            start: line_start,
            end: line_start + line_len,
        }),
        message: message.to_owned(),
        explanation: "Never commit credentials to config files; inject them via environment variables or a secret manager.".into(),
        remediation: None,
    }
}

fn has_aws_access_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let slice = &bytes[i..i + 20];
        let prefix_ok = slice.starts_with(b"AKIA") || slice.starts_with(b"ASIA");
        if !prefix_ok {
            continue;
        }
        let left_ok = i == 0 || !is_token_byte(bytes[i - 1]);
        let right_ok = i + 20 == bytes.len() || !is_token_byte(bytes[i + 20]);
        let body_ok = slice[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if left_ok && right_ok && body_ok {
            return true;
        }
    }
    false
}

fn has_prefixed_token(line: &str, prefixes: &[&str], min_suffix_len: usize) -> bool {
    for prefix in prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = line[search_from..].find(prefix) {
            let start = search_from + rel;
            let after = start + prefix.len();
            let left_ok = start == 0 || !is_token_byte(line.as_bytes()[start - 1]);
            let suffix_len = line[after..]
                .bytes()
                .take_while(|b| is_token_byte(*b))
                .count();
            if left_ok && suffix_len >= min_suffix_len {
                let candidate = &line[after..after + suffix_len];
                if !is_placeholder(candidate) {
                    return true;
                }
            }
            search_from = after;
        }
    }
    false
}

fn detect_sensitive_assignment(trimmed: &str) -> Option<&'static str> {
    let without_list = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
    let candidate = without_list
        .strip_prefix("ENV ")
        .or_else(|| without_list.strip_prefix("ARG "))
        .unwrap_or(without_list)
        .trim();

    let (raw_key, raw_val) = split_assignment(candidate)?;
    let key_lower = raw_key
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_lowercase();
    let matched_key = SENSITIVE_KEYS
        .iter()
        .copied()
        .find(|&k| key_lower == k || key_lower.ends_with(&format!("_{k}")))?;

    let val = strip_quotes(raw_val.trim());
    if val.len() < 8 || is_template_or_placeholder(val) {
        return None;
    }
    Some(matched_key)
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let colon = line.find(':');
    let eq = line.find('=');
    let idx = match (colon, eq) {
        (Some(c), Some(e)) => c.min(e),
        (Some(c), None) => c,
        (None, Some(e)) => e,
        (None, None) => return None,
    };
    let (left, right) = line.split_at(idx);
    let val = &right[1..];
    if val.starts_with("//") {
        return None;
    }
    Some((left, val))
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

fn is_template_or_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('$')
        || trimmed.starts_with("{{")
        || trimmed.starts_with("<")
        || trimmed.contains("${")
        || trimmed.contains("{{")
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("null")
    {
        return true;
    }
    is_placeholder(trimmed)
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    PLACEHOLDER_TOKENS.iter().any(|tok| lower.contains(tok))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[cfg(test)]
mod tests {
    use super::check_common_hygiene;
    use crate::model::Severity;
    use crate::patch::apply_safe_fixes;

    #[test]
    fn detects_and_fixes_crlf_trailing_ws_and_missing_eof() {
        let src = "a: 1   \r\nb: 2\t";
        let mut diags = Vec::new();
        check_common_hygiene(src, &mut diags);

        assert!(diags.iter().any(|d| d.id == "hygiene_crlf_line_endings"));
        assert!(diags.iter().any(|d| d.id == "hygiene_trailing_whitespace"));
        assert!(diags.iter().any(|d| d.id == "hygiene_missing_eof_newline"));

        let (patched, applied) = apply_safe_fixes(src, &diags);
        assert_eq!(applied, 3);
        assert_eq!(patched, "a: 1\nb: 2\n");
    }

    #[test]
    fn detects_real_secrets_without_echoing_values() {
        let aws_fake = format!("aws_key: {}{}\n", "AKIA", "1234567890ABCDEF");
        let mut diags = Vec::new();
        check_common_hygiene(&aws_fake, &mut diags);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].id, "hygiene_hardcoded_secret");
        assert_eq!(diags[0].severity, Severity::Critical);
        assert!(!diags[0].message.contains("1234567890ABCDEF"));

        let gh_fake = format!("token: {}{}\n", "ghp_", "AbCdEfGhIjKlMnOpQrSt1234");
        let mut gh_diags = Vec::new();
        check_common_hygiene(&gh_fake, &mut gh_diags);
        assert_eq!(gh_diags.len(), 1);

        let pem = "-----BEGIN RSA PRIVATE KEY-----\n";
        let mut pem_diags = Vec::new();
        check_common_hygiene(pem, &mut pem_diags);
        assert_eq!(pem_diags.len(), 1);

        let pw = "DB_PASSWORD: \"s3cr3tValue!99\"\n";
        let mut pw_diags = Vec::new();
        check_common_hygiene(pw, &mut pw_diags);
        assert_eq!(pw_diags.len(), 1);
        assert!(!pw_diags[0].message.contains("s3cr3tValue"));
    }

    #[test]
    fn ignores_env_vars_templates_and_placeholders() {
        let src = "\
# password: supersecretvalue
password: ${DB_PASSWORD}
api_key: ${{ secrets.API_KEY }}
client_secret: changeme_later
secret: <your-secret-here>
";
        let mut diags = Vec::new();
        check_common_hygiene(src, &mut diags);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }
}
