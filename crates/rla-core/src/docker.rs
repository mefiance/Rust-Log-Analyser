use std::sync::OnceLock;

use crate::rules::{
    ErrorRule, EventRule, RuleSet, contains_ascii_ignore_case, infer_severity_from_text,
};
use crate::source::{ParsedLine, Severity};

static DOCKER_RULES: OnceLock<RuleSet> = OnceLock::new();

static DOCKER_ERROR_RULES: &[ErrorRule] = &[
    ErrorRule {
        id: "docker_port_in_use",
        severity: Severity::Error,
        title: "Host port already allocated",
        explanation: "Another process or container is already bound to the requested host port.",
        common_fix: "Stop the conflicting container/process (`lsof -i :<port>` or `docker ps`) or change the host port mapping in `compose.yaml`.",
        triggers: &[
            "port is already allocated",
            "address already in use",
            "bind: address already in use",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_oom_killed",
        severity: Severity::Critical,
        title: "Container killed due to Out-Of-Memory (OOMKilled / exit 137)",
        explanation: "The Linux kernel OOM killer terminated the container because it exceeded its memory limit or host RAM was exhausted.",
        common_fix: "Increase `deploy.resources.limits.memory` / `--memory`, check for memory leaks, or add swap on small hosts.",
        triggers: &[
            "oomkilled",
            "oom-killed",
            "exited with code 137",
            "exit code 137",
            "killed process",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_image_pull_failed",
        severity: Severity::Error,
        title: "Container image pull or registry authentication failed",
        explanation: "Docker could not pull the requested image tag from the registry (missing tag, network issue, or missing credentials).",
        common_fix: "Verify the image name/tag, run `docker login <registry>`, and check outbound registry connectivity or rate limits.",
        triggers: &[
            "pull access denied",
            "manifest unknown",
            "manifest for ",
            "toomanyrequests",
            "repository does not exist",
            "error response from daemon: pull",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_daemon_unreachable",
        severity: Severity::Critical,
        title: "Cannot connect to Docker daemon",
        explanation: "The Docker CLI cannot reach the Docker Engine socket (`docker.sock`) or daemon.",
        common_fix: "Start the Docker service (`sudo systemctl start docker` or Docker Desktop) and ensure your user is in the `docker` group.",
        triggers: &[
            "cannot connect to the docker daemon",
            "is the docker daemon running",
            "docker.sock: connect: permission denied",
            "docker.sock: no such file",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_connection_refused",
        severity: Severity::Error,
        title: "Upstream service connection refused",
        explanation: "A container tried to connect to a dependency (DB, Redis, API) that is not listening yet or is on the wrong host/port.",
        common_fix: "Use the Compose service name instead of `localhost`, verify target port, and add `depends_on` with `condition: service_healthy`.",
        triggers: &["econnrefused", "connection refused", "dial tcp"],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_dns_failed",
        severity: Severity::Error,
        title: "Service or DNS hostname resolution failed",
        explanation: "A container failed to resolve a hostname or upstream Compose service name.",
        common_fix: "Ensure both containers share the same Docker network and verify DNS settings (`8.8.8.8` / systemd-resolved) if resolving external hosts.",
        triggers: &[
            "could not resolve host",
            "temporary failure in name resolution",
            "name or service not known",
            "enotfound",
            "no such host",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_permission_denied",
        severity: Severity::Error,
        title: "Filesystem or bind-mount permission denied",
        explanation: "The container UID lacks read/write permissions on a mounted volume or entrypoint script.",
        common_fix: "Match host directory ownership (`chown`) to the container UID/GID, check `:ro` mounts, or verify SELinux `:Z`/`:z` labels.",
        triggers: &["eacces", "permission denied"],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_disk_full",
        severity: Severity::Critical,
        title: "No space left on device (ENOSPC)",
        explanation: "Host disk or `/var/lib/docker` ran out of space or inodes.",
        common_fix: "Reclaim space with `docker system df` and `docker system prune -af --volumes` (careful with unused volumes) or expand disk.",
        triggers: &["no space left on device", "enospc"],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_segfault",
        severity: Severity::Critical,
        title: "Container process crashed with SIGSEGV (exit 139)",
        explanation: "A process inside the container terminated with a segmentation fault.",
        common_fix: "Inspect core/app stack traces, verify native binary architecture (`amd64` vs `arm64`), and update base image/dependencies.",
        triggers: &[
            "exited with code 139",
            "exit code 139",
            "segmentation fault",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_exec_format",
        severity: Severity::Error,
        title: "Executable format / CPU architecture mismatch",
        explanation: "The image binary architecture (e.g. `linux/amd64` vs `linux/arm64`) does not match the host or lacks a valid shebang.",
        common_fix: "Rebuild or pull with `--platform linux/amd64` (or `arm64`) matching your host, or add `#!/bin/sh` to entrypoint scripts.",
        triggers: &[
            "exec format error",
            "exec user process caused: exec format error",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_unhealthy",
        severity: Severity::Error,
        title: "Container healthcheck failed / dependency unhealthy",
        explanation: "Docker marked a container `unhealthy` after consecutive healthcheck probe failures.",
        common_fix: "Inspect `docker inspect --format='{{json .State.Health}}' <container>` and check the healthcheck command, timeout, and `start_period`.",
        triggers: &[
            "is unhealthy",
            "dependency failed to start",
            "healthcheck failed",
            "unhealthy",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_db_auth_failed",
        severity: Severity::Error,
        title: "Database authentication failed",
        explanation: "The application could not authenticate to Postgres/MySQL/Redis using the configured credentials.",
        common_fix: "Verify `.env` / Compose environment variables match the initialized DB volume (changing password env vars does not alter an existing data volume).",
        triggers: &[
            "password authentication failed",
            "access denied for user",
            "wrongpass",
            "noauth authentication required",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "docker_missing_env_or_file",
        severity: Severity::Warning,
        title: "Missing environment variable or configuration file",
        explanation: "Compose or the container entrypoint referenced an unset variable or missing config file.",
        common_fix: "Check `.env` file presence/path and confirm required variables and bind-mounted config files exist.",
        triggers: &[
            "variable is not set",
            "no such file or directory",
            "enoent",
            "missing required environment",
        ],
        required_all: &[],
    },
];

static DOCKER_EVENT_RULES: &[EventRule] = &[
    EventRule {
        id: "docker_healthcheck_noise",
        category: "noise",
        summary: "Routine healthcheck / HTTP 200 traffic",
        triggers: &[
            "/health",
            "/healthz",
            "/readyz",
            "get / ",
            "\" 200 ",
            "healthcheck",
        ],
        is_noise: true,
    },
    EventRule {
        id: "docker_listening",
        category: "startup",
        summary: "Service started and listening",
        triggers: &[
            "listening on",
            "server started",
            "started on ",
            "ready to accept connections",
            "database system is ready",
            "application startup complete",
        ],
        is_noise: false,
    },
    EventRule {
        id: "docker_lifecycle",
        category: "lifecycle",
        summary: "Container lifecycle transition",
        triggers: &[
            "container ",
            "graceful shutdown",
            "shutting down",
            "migrations applied",
        ],
        is_noise: false,
    },
];

/// Returns the compiled Docker/Compose rule set.
pub fn rules() -> &'static RuleSet {
    DOCKER_RULES.get_or_init(|| RuleSet::compile(DOCKER_ERROR_RULES, DOCKER_EVENT_RULES))
}

/// Parses a Docker or Docker Compose log line without heap allocations.
pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    let mut component: Option<&str> = None;
    let mut rest = raw;

    // Match `service-1  | <rest>` Compose prefix.
    if let Some(pipe_idx) = rest.find(" | ") {
        let prefix = rest[..pipe_idx].trim();
        if !prefix.is_empty() && prefix.len() <= 64 && !prefix.contains(' ') {
            component = Some(prefix);
            rest = rest[pipe_idx + 3..].trim_start();
        }
    }

    let (timestamp, after_ts) = split_leading_iso_timestamp(rest);
    let (explicit_sev, message) = split_leading_level(after_ts);
    let severity = explicit_sev.unwrap_or_else(|| infer_severity_from_text(message));

    ParsedLine {
        timestamp,
        component,
        severity,
        message,
        raw,
    }
}

fn split_leading_iso_timestamp(s: &str) -> (Option<&str>, &str) {
    let b = s.as_bytes();
    if b.len() >= 20
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && let Some(space) = s.find(' ')
        && space >= 19
    {
        return (Some(&s[..space]), s[space + 1..].trim_start());
    }
    (None, s)
}

fn split_leading_level(s: &str) -> (Option<Severity>, &str) {
    let b = s.as_bytes();
    for (token, sev) in [
        ("CRITICAL", Severity::Critical),
        ("FATAL", Severity::Critical),
        ("ERROR", Severity::Error),
        ("ERR", Severity::Error),
        ("WARN", Severity::Warning),
        ("WARNING", Severity::Warning),
        ("INFO", Severity::Info),
        ("DEBUG", Severity::Debug),
    ] {
        let len = token.len();
        if b.len() > len
            && b[..len].eq_ignore_ascii_case(token.as_bytes())
            && matches!(b[len], b' ' | b':' | b']' | b'\t')
        {
            let rest = s[len..].trim_start_matches([':', ']', ' ', '\t']);
            return (Some(sev), rest);
        }
    }

    if contains_ascii_ignore_case(b, b"level=error")
        || contains_ascii_ignore_case(b, b"level=fatal")
    {
        return (Some(Severity::Error), s);
    }
    if contains_ascii_ignore_case(b, b"level=warn") {
        return (Some(Severity::Warning), s);
    }
    if contains_ascii_ignore_case(b, b"level=info") {
        return (Some(Severity::Info), s);
    }
    if contains_ascii_ignore_case(b, b"level=debug") {
        return (Some(Severity::Debug), s);
    }

    (None, s)
}

#[cfg(test)]
mod tests {
    use super::{parse_line, rules};
    use crate::source::Severity;

    #[test]
    fn parses_compose_prefix_timestamp_and_level() {
        let line = "api-1  | 2026-12-12T06:00:00Z ERROR bind failed: address already in use";
        let parsed = parse_line(line);
        assert_eq!(parsed.component, Some("api-1"));
        assert_eq!(parsed.timestamp, Some("2026-12-12T06:00:00Z"));
        assert_eq!(parsed.severity, Severity::Error);
        assert_eq!(parsed.message, "bind failed: address already in use");

        let matched = rules()
            .match_error(parsed.raw)
            .expect("matches port in use");
        assert_eq!(matched.id, "docker_port_in_use");
    }

    #[test]
    fn matches_healthy_events_and_noise() {
        let ready = rules()
            .match_event("db-1  | database system is ready to accept connections")
            .expect("matches startup");
        assert!(!ready.is_noise);

        let noise = rules()
            .match_event("api-1  | GET /healthz 200 OK")
            .expect("matches healthcheck");
        assert!(noise.is_noise);
    }
}
