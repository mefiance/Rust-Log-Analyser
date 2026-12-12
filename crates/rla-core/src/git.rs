use std::sync::OnceLock;

use crate::rules::{ErrorRule, EventRule, RuleSet, infer_severity_from_text};
use crate::source::{ParsedLine, Severity};

static GIT_RULES: OnceLock<RuleSet> = OnceLock::new();

static GIT_ERROR_RULES: &[ErrorRule] = &[
    ErrorRule {
        id: "git_merge_conflict",
        severity: Severity::Error,
        title: "Merge or rebase conflict",
        explanation: "Git encountered overlapping edits that could not be merged automatically.",
        common_fix: "Resolve conflict markers (`<<<<<<<` / `>>>>>>>`) in the listed files, then run `git add <file>` and `git commit` (or `git rebase --continue`).",
        triggers: &[
            "conflict (",
            "automatic merge failed; fix conflicts",
            "could not apply ",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_non_fast_forward",
        severity: Severity::Error,
        title: "Push rejected (non-fast-forward / remote ahead)",
        explanation: "The remote branch has commits not present in your local branch.",
        common_fix: "Run `git pull --rebase` (or `git fetch && git rebase origin/<branch>`) and resolve any conflicts before pushing again.",
        triggers: &[
            "non-fast-forward",
            "updates were rejected because the remote contains work",
            "updates were rejected because the tip of your current branch is behind",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_auth_failed",
        severity: Severity::Critical,
        title: "Git remote authentication failed",
        explanation: "SSH key verification or HTTPS token/credential authentication was rejected by the remote host.",
        common_fix: "For SSH check `ssh -T git@github.com` and `ssh-add -l`; for HTTPS use a valid Personal Access Token (PAT) via your credential helper.",
        triggers: &[
            "permission denied (publickey)",
            "authentication failed for",
            "could not read from remote repository",
            "invalid username or token",
            "support for password authentication was removed",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_index_lock",
        severity: Severity::Error,
        title: "Stale or concurrent .git/index.lock exists",
        explanation: "Another git process is running, or a previous git command crashed and left `.git/index.lock` behind.",
        common_fix: "Ensure no git/IDE process is running (`ps aux | grep git`), then remove `.git/index.lock`.",
        triggers: &[
            "index.lock': file exists",
            "unable to create '",
            "another git process seems to be running",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_dirty_working_tree",
        severity: Severity::Error,
        title: "Local changes would be overwritten by checkout/merge",
        explanation: "Uncommitted modifications conflict with files changed in the target branch or pull.",
        common_fix: "Commit your work or run `git stash push -m wip`, perform the checkout/pull, and then `git stash pop`.",
        triggers: &[
            "would be overwritten by merge",
            "would be overwritten by checkout",
            "please commit your changes or stash them",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_detached_head",
        severity: Severity::Warning,
        title: "Repository is in detached HEAD state",
        explanation: "HEAD points directly to a commit rather than a branch, so new commits are not on any named branch.",
        common_fix: "Create a branch to keep work (`git switch -c <branch>`) or return to your branch (`git switch main`).",
        triggers: &["detached head", "you are in 'detached head' state"],
        required_all: &[],
    },
    ErrorRule {
        id: "git_not_a_repo",
        severity: Severity::Error,
        title: "Not inside a Git repository",
        explanation: "No `.git` directory was found in the current directory or any parent directory.",
        common_fix: "Change into the project root directory or initialize one with `git init`.",
        triggers: &["not a git repository"],
        required_all: &[],
    },
    ErrorRule {
        id: "git_unrelated_histories",
        severity: Severity::Error,
        title: "Refusing to merge unrelated histories",
        explanation: "The local and remote branches do not share a common ancestor commit.",
        common_fix: "If merging two distinct roots is intentional, pass `git merge --allow-unrelated-histories` (or `git pull --allow-unrelated-histories`).",
        triggers: &["refusing to merge unrelated histories"],
        required_all: &[],
    },
    ErrorRule {
        id: "git_hook_declined",
        severity: Severity::Error,
        title: "Git hook declined commit or push",
        explanation: "A `pre-commit`, `commit-msg`, or server-side `pre-receive` hook rejected the change.",
        common_fix: "Read the linter/policy failure above the hook error, fix the issue, and retry.",
        triggers: &[
            "remote rejected",
            "pre-receive hook declined",
            "hook declined",
            "pre-commit hook",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_rpc_or_large_file",
        severity: Severity::Error,
        title: "Git HTTP/RPC transfer failed or file exceeds size limit",
        explanation: "The remote rejected a large push/file or the HTTP buffer dropped mid-transfer.",
        common_fix: "Remove oversized binaries from history (`git lfs` or `git filter-repo`) and verify network stability.",
        triggers: &[
            "rpc failed",
            "exceeds github's file size limit",
            "large files detected",
            "http 413",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "git_bad_revision",
        severity: Severity::Error,
        title: "Unknown Git revision, pathspec, or corrupt object",
        explanation: "Git could not resolve the specified branch, tag, commit SHA, or file path.",
        common_fix: "Fetch latest refs (`git fetch --all --prune`) and verify the branch/tag name or commit hash.",
        triggers: &[
            "bad revision",
            "unknown revision or path",
            "did not match any file(s) known to git",
            "bad object",
        ],
        required_all: &[],
    },
];

static GIT_EVENT_RULES: &[EventRule] = &[
    EventRule {
        id: "git_metadata_noise",
        category: "noise",
        summary: "Commit metadata / diff header lines",
        triggers: &[
            "author:",
            "merge:",
            "diff --git ",
            "index ",
            "--- a/",
            "+++ b/",
            "@@ ",
            "delta compression",
            "counting objects:",
            "compressing objects:",
            "writing objects:",
        ],
        is_noise: true,
    },
    EventRule {
        id: "git_commit_event",
        category: "commit",
        summary: "Commit recorded",
        triggers: &["commit "],
        is_noise: false,
    },
    EventRule {
        id: "git_transfer_event",
        category: "sync",
        summary: "Branch / remote sync activity",
        triggers: &[
            "fast-forward",
            "already up to date",
            "switched to branch",
            "switched to a new branch",
            " -> ",
            "merge made by",
        ],
        is_noise: false,
    },
];

/// Returns the compiled Git rule set.
pub fn rules() -> &'static RuleSet {
    GIT_RULES.get_or_init(|| RuleSet::compile(GIT_ERROR_RULES, GIT_EVENT_RULES))
}

/// Parses `git log` entries and operational Git CLI messages zero-copy.
pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    let trimmed = raw.trim();

    if let Some(rest) = trimmed.strip_prefix("fatal:") {
        return ParsedLine {
            timestamp: None,
            component: Some("git"),
            severity: Severity::Critical,
            message: rest.trim_start(),
            raw,
        };
    }
    if let Some(rest) = trimmed.strip_prefix("error:") {
        return ParsedLine {
            timestamp: None,
            component: Some("git"),
            severity: Severity::Error,
            message: rest.trim_start(),
            raw,
        };
    }
    if let Some(rest) = trimmed.strip_prefix("warning:") {
        return ParsedLine {
            timestamp: None,
            component: Some("git"),
            severity: Severity::Warning,
            message: rest.trim_start(),
            raw,
        };
    }
    if let Some(rest) = trimmed.strip_prefix("Date:") {
        return ParsedLine {
            timestamp: Some(rest.trim()),
            component: Some("git-log"),
            severity: Severity::Debug,
            message: trimmed,
            raw,
        };
    }
    if trimmed.starts_with("commit ") && is_hex_token(&trimmed[7..]) {
        return ParsedLine {
            timestamp: None,
            component: Some("commit"),
            severity: Severity::Info,
            message: trimmed,
            raw,
        };
    }
    if looks_like_oneline_commit(trimmed) {
        return ParsedLine {
            timestamp: None,
            component: Some("commit"),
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

fn is_hex_token(s: &str) -> bool {
    let token = s.split_whitespace().next().unwrap_or("");
    (7..=40).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_oneline_commit(line: &str) -> bool {
    let mut parts = line.splitn(2, ' ');
    let Some(hash) = parts.next() else {
        return false;
    };
    let Some(rest) = parts.next() else {
        return false;
    };
    !rest.is_empty()
        && (7..=40).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::{parse_line, rules};
    use crate::source::Severity;

    #[test]
    fn parses_git_fatal_push_rejection() {
        let line = "error: failed to push some refs to 'origin' (non-fast-forward)";
        let parsed = parse_line(line);
        assert_eq!(parsed.severity, Severity::Error);
        assert_eq!(parsed.component, Some("git"));
        let rule = rules()
            .match_error(parsed.raw)
            .expect("matches non-fast-forward");
        assert_eq!(rule.id, "git_non_fast_forward");
    }

    #[test]
    fn parses_git_commit_header_as_info_event() {
        let line = "commit 0123456789abcdef0123456789abcdef01234567";
        let parsed = parse_line(line);
        assert_eq!(parsed.severity, Severity::Info);
        assert_eq!(parsed.component, Some("commit"));
        let event = rules()
            .match_event(parsed.raw)
            .expect("matches commit event");
        assert_eq!(event.id, "git_commit_event");
        assert!(!event.is_noise);
    }
}
