use aho_corasick::{AhoCorasick, MatchKind};

use crate::source::Severity;

/// Known error signature with human-readable explanation and remediation.
pub struct ErrorRule {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub explanation: &'static str,
    pub common_fix: &'static str,
    pub triggers: &'static [&'static str],
    pub required_all: &'static [&'static str],
}

/// Known routine or milestone event signature.
pub struct EventRule {
    pub id: &'static str,
    pub category: &'static str,
    pub summary: &'static str,
    pub triggers: &'static [&'static str],
    pub is_noise: bool,
}

/// Compiled Aho-Corasick multi-pattern matcher for a single log domain.
pub struct RuleSet {
    error_rules: &'static [ErrorRule],
    error_ac: Option<AhoCorasick>,
    error_pattern_to_rule: Vec<usize>,
    event_rules: &'static [EventRule],
    event_ac: Option<AhoCorasick>,
    event_pattern_to_rule: Vec<usize>,
}

impl RuleSet {
    /// Compiles static error and event rule tables into case-insensitive automata.
    pub fn compile(error_rules: &'static [ErrorRule], event_rules: &'static [EventRule]) -> Self {
        let mut error_patterns = Vec::new();
        let mut error_pattern_to_rule = Vec::new();
        for (rule_idx, rule) in error_rules.iter().enumerate() {
            for &trigger in rule.triggers {
                error_patterns.push(trigger);
                error_pattern_to_rule.push(rule_idx);
            }
        }
        let error_ac = if error_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&error_patterns)
                    .expect("valid static error trigger patterns"),
            )
        };

        let mut event_patterns = Vec::new();
        let mut event_pattern_to_rule = Vec::new();
        for (rule_idx, rule) in event_rules.iter().enumerate() {
            for &trigger in rule.triggers {
                event_patterns.push(trigger);
                event_pattern_to_rule.push(rule_idx);
            }
        }
        let event_ac = if event_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&event_patterns)
                    .expect("valid static event trigger patterns"),
            )
        };

        Self {
            error_rules,
            error_ac,
            error_pattern_to_rule,
            event_rules,
            event_ac,
            event_pattern_to_rule,
        }
    }

    /// Returns the highest-priority matching error rule for `line`, if any.
    pub fn match_error(&self, line: &str) -> Option<&'static ErrorRule> {
        let ac = self.error_ac.as_ref()?;
        let mut best_idx: Option<usize> = None;

        for mat in ac.find_overlapping_iter(line.as_bytes()) {
            let rule_idx = self.error_pattern_to_rule[mat.pattern().as_usize()];
            if best_idx.is_some_and(|best| rule_idx >= best) {
                continue;
            }
            let rule = &self.error_rules[rule_idx];
            if rule
                .required_all
                .iter()
                .all(|req| contains_ascii_ignore_case(line.as_bytes(), req.as_bytes()))
            {
                best_idx = Some(rule_idx);
                if rule_idx == 0 {
                    break;
                }
            }
        }

        best_idx.map(|idx| &self.error_rules[idx])
    }

    /// Returns the highest-priority matching event rule for `line`, if any.
    pub fn match_event(&self, line: &str) -> Option<&'static EventRule> {
        let ac = self.event_ac.as_ref()?;
        let mut best_idx: Option<usize> = None;

        for mat in ac.find_overlapping_iter(line.as_bytes()) {
            let rule_idx = self.event_pattern_to_rule[mat.pattern().as_usize()];
            if best_idx.is_some_and(|best| rule_idx >= best) {
                continue;
            }
            best_idx = Some(rule_idx);
            if rule_idx == 0 {
                break;
            }
        }

        best_idx.map(|idx| &self.event_rules[idx])
    }
}

/// Case-insensitive ASCII substring search without allocation.
pub fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Infers severity from common log tokens when a domain header does not specify one explicitly.
pub fn infer_severity_from_text(line: &str) -> Severity {
    let bytes = line.as_bytes();
    if contains_ascii_ignore_case(bytes, b"panic")
        || contains_ascii_ignore_case(bytes, b"fatal")
        || contains_ascii_ignore_case(bytes, b"critical")
        || contains_ascii_ignore_case(bytes, b"emerg")
        || contains_ascii_ignore_case(bytes, b"oom-killer")
        || contains_ascii_ignore_case(bytes, b"out of memory")
        || contains_ascii_ignore_case(bytes, b"oomkilled")
        || contains_ascii_ignore_case(bytes, b"segfault")
    {
        return Severity::Critical;
    }
    if contains_ascii_ignore_case(bytes, b"error")
        || contains_ascii_ignore_case(bytes, b"err:")
        || contains_ascii_ignore_case(bytes, b"failed")
        || contains_ascii_ignore_case(bytes, b"failure")
        || contains_ascii_ignore_case(bytes, b"exception")
        || contains_ascii_ignore_case(bytes, b"traceback")
        || contains_ascii_ignore_case(bytes, b"conflict")
        || contains_ascii_ignore_case(bytes, b"rejected")
        || contains_ascii_ignore_case(bytes, b"denied")
        || contains_ascii_ignore_case(bytes, b"crashloopbackoff")
        || contains_ascii_ignore_case(bytes, b"imagepullbackoff")
    {
        return Severity::Error;
    }
    if contains_ascii_ignore_case(bytes, b"warn")
        || contains_ascii_ignore_case(bytes, b"deprecated")
        || contains_ascii_ignore_case(bytes, b"retry")
        || contains_ascii_ignore_case(bytes, b"timeout")
        || contains_ascii_ignore_case(bytes, b"timed out")
    {
        return Severity::Warning;
    }
    if contains_ascii_ignore_case(bytes, b"debug") || contains_ascii_ignore_case(bytes, b"trace") {
        return Severity::Debug;
    }
    Severity::Info
}

/// Normalizes volatile numbers, hex IDs, and quoted strings so recurring errors group together.
pub fn normalize_fingerprint(msg: &str) -> String {
    const MAX_LEN: usize = 160;
    let mut out = String::with_capacity(msg.len().min(MAX_LEN));
    let bytes = msg.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() && out.len() < MAX_LEN {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push_str("<STR>");
            continue;
        }
        if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            i += 2;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            out.push_str("<HEX>");
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || bytes[i] == b'.'
                    || bytes[i] == b'-'
                    || bytes[i] == b':')
            {
                i += 1;
            }
            let token = &bytes[start..i];
            if token.len() >= 16 && token.contains(&b'-') {
                out.push_str("<ID>");
            } else {
                out.push_str("<N>");
            }
            continue;
        }
        if b.is_ascii() {
            out.push(b.to_ascii_lowercase() as char);
            i += 1;
        } else if let Some(ch) = msg[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out.trim().to_owned()
}

/// Truncates a sample line cleanly on a UTF-8 character boundary.
pub fn truncate_sample(line: &str, max_bytes: usize) -> String {
    if line.len() <= max_bytes {
        return line.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&line[..end]);
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use super::{ErrorRule, EventRule, RuleSet, normalize_fingerprint};
    use crate::source::Severity;

    static TEST_ERRORS: &[ErrorRule] = &[ErrorRule {
        id: "port_in_use",
        severity: Severity::Error,
        title: "Port already in use",
        explanation: "Another process is bound to the port.",
        common_fix: "Stop the conflicting service.",
        triggers: &["address already in use"],
        required_all: &["bind"],
    }];

    static TEST_EVENTS: &[EventRule] = &[EventRule {
        id: "ready",
        category: "lifecycle",
        summary: "Service ready",
        triggers: &["listening on"],
        is_noise: false,
    }];

    #[test]
    fn ruleset_checks_required_all_tokens() {
        let rules = RuleSet::compile(TEST_ERRORS, TEST_EVENTS);
        assert!(
            rules
                .match_error("bind failed: address already in use")
                .is_some()
        );
        assert!(rules.match_error("address already in use").is_none());
        assert!(
            rules
                .match_event("server listening on 0.0.0.0:8080")
                .is_some()
        );
    }

    #[test]
    fn fingerprint_normalizes_numbers_and_quotes() {
        let a = normalize_fingerprint("worker 12 failed connecting to \"db-1\" after 45ms");
        let b = normalize_fingerprint("worker 99 failed connecting to \"db-2\" after 1200ms");
        assert_eq!(a, b);
    }
}
