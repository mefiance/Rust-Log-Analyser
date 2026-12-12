use std::sync::OnceLock;

use crate::rules::{
    ErrorRule, EventRule, RuleSet, contains_ascii_ignore_case, infer_severity_from_text,
};
use crate::source::{ParsedLine, Severity};

static K3S_RULES: OnceLock<RuleSet> = OnceLock::new();

static K3S_ERROR_RULES: &[ErrorRule] = &[
    ErrorRule {
        id: "k3s_crash_loop",
        severity: Severity::Critical,
        title: "Pod stuck in CrashLoopBackOff",
        explanation: "The container repeatedly starts and exits non-zero; kubelet is backing off restarts.",
        common_fix: "Check previous container logs (`kubectl logs <pod> --previous`) and exit reason (`kubectl describe pod <pod>`).",
        triggers: &["crashloopbackoff", "back-off restarting failed container"],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_image_pull",
        severity: Severity::Error,
        title: "ImagePullBackOff / ErrImagePull",
        explanation: "containerd/kubelet failed to pull the container image for the pod.",
        common_fix: "Verify image tag, `imagePullSecrets`, private registry configuration in `/etc/rancher/k3s/registries.yaml`, and node DNS/TLS.",
        triggers: &[
            "imagepullbackoff",
            "errimagepull",
            "failed to pull image",
            "pull image",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_oom_killed",
        severity: Severity::Critical,
        title: "Pod container OOMKilled",
        explanation: "The container hit its cgroup memory limit or node memory pressure and was killed by the kernel.",
        common_fix: "Increase `resources.limits.memory` in the Deployment/Pod spec or reduce in-process memory usage.",
        triggers: &["oomkilled", "oomkill", "reason:oomkilled"],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_failed_scheduling",
        severity: Severity::Error,
        title: "Pod scheduling failed (insufficient resources / taints)",
        explanation: "kube-scheduler could not place the pod on any node due to CPU/RAM limits, taints, or node selectors.",
        common_fix: "Run `kubectl describe pod <pod>` for the exact node filter counts; lower resource requests, adjust tolerations, or add capacity.",
        triggers: &[
            "failedscheduling",
            "insufficient cpu",
            "insufficient memory",
            "0/1 nodes are available",
            "untolerated taint",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_probe_failed",
        severity: Severity::Warning,
        title: "Readiness or Liveness probe failed",
        explanation: "kubelet health probes failed against the container port/path, causing Traffic removal or container restarts.",
        common_fix: "Check probe path/port, verify the app binds `0.0.0.0` (not `127.0.0.1`), and increase `initialDelaySeconds` / `failureThreshold`.",
        triggers: &[
            "readiness probe failed",
            "liveness probe failed",
            "startup probe failed",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_config_error",
        severity: Severity::Error,
        title: "CreateContainerConfigError (missing Secret or ConfigMap)",
        explanation: "The pod references a ConfigMap, Secret, or key that does not exist in its namespace.",
        common_fix: "Verify the Secret/ConfigMap exists in the same namespace (`kubectl get secret,cm -n <ns>`) and check key spelling.",
        triggers: &["createcontainerconfigerror", "secret \"", "configmap \""],
        required_all: &["not found"],
    },
    ErrorRule {
        id: "k3s_failed_mount",
        severity: Severity::Error,
        title: "Volume mount / PVC attachment failed",
        explanation: "kubelet could not attach or mount a PersistentVolumeClaim (local-path, NFS, or CSI driver).",
        common_fix: "Check `kubectl get pvc -A` and `kubectl describe pvc <name>`; ensure `local-path-provisioner` or CSI pods are running and target path permissions allow access.",
        triggers: &[
            "failedmount",
            "unable to attach or mount volumes",
            "failedbinding",
            "no persistent volumes available",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_tls_x509",
        severity: Severity::Critical,
        title: "Kubernetes / k3s TLS x509 certificate error",
        explanation: "A cluster component rejected a TLS certificate because it is expired, untrusted, or missing SANs.",
        common_fix: "Check cluster clock sync (NTP/chrony) and inspect/rotate k3s certs with `k3s certificate check --output table` and `k3s certificate rotate`.",
        triggers: &[
            "x509: certificate",
            "certificate has expired",
            "signed by unknown authority",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_apiserver_unreachable",
        severity: Severity::Critical,
        title: "k3s API server (port 6443) unreachable",
        explanation: "A client or agent cannot connect to the Kubernetes API server on port 6443.",
        common_fix: "Check `systemctl status k3s` (or `k3s-agent`), verify port 6443 is open in firewall/UFW, and check `/etc/rancher/k3s/k3s.yaml` server address.",
        triggers: &[
            "6443: connect: connection refused",
            "connection to the server localhost:8080 was refused",
            "apiserver not ready",
            "failed to get server version",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_datastore_error",
        severity: Severity::Critical,
        title: "k3s datastore (kine / sqlite / etcd) error",
        explanation: "The k3s control plane datastore is locked, timing out, or failing leader election.",
        common_fix: "Check disk I/O latency and free disk space on `/var/lib/rancher/k3s/server/db`; verify etcd quorum if running HA.",
        triggers: &[
            "etcdserver: request timed out",
            "database is locked",
            "mvcc: database space exceeded",
            "failed to acquire lease",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_rbac_forbidden",
        severity: Severity::Error,
        title: "RBAC authorization forbidden",
        explanation: "A ServiceAccount or user lacks permission to access the requested Kubernetes API resource.",
        common_fix: "Bind an appropriate Role/ClusterRole to the ServiceAccount via RoleBinding or ClusterRoleBinding.",
        triggers: &["is forbidden: user \"", "forbidden: cannot "],
        required_all: &[],
    },
    ErrorRule {
        id: "k3s_node_pressure_or_not_ready",
        severity: Severity::Critical,
        title: "Node NotReady / PLEG / Resource pressure",
        explanation: "The k3s node reported NotReady, DiskPressure, MemoryPressure, or containerd PLEG instability.",
        common_fix: "Run `kubectl describe node <name>`, check `systemctl status k3s-agent`, and free disk space under `/var/lib/rancher/k3s`.",
        triggers: &[
            "nodenotready",
            "pleg is not healthy",
            "diskpressure",
            "memorypressure",
            "evicted",
        ],
        required_all: &[],
    },
];

static K3S_EVENT_RULES: &[EventRule] = &[
    EventRule {
        id: "k3s_reconcile_noise",
        category: "noise",
        summary: "Routine controller sync / reconcile",
        triggers: &[
            "syncing ",
            "reconciling ",
            "successfully synced",
            "periodic ",
            "healthz check",
        ],
        is_noise: true,
    },
    EventRule {
        id: "k3s_ready",
        category: "startup",
        summary: "k3s / Kubernetes component ready",
        triggers: &[
            "k3s is up and running",
            "successfully acquired lease",
            "node is ready",
            "started container",
            "successfully assigned",
            "deployment successfully rolled out",
        ],
        is_noise: false,
    },
    EventRule {
        id: "k3s_lifecycle",
        category: "lifecycle",
        summary: "Pod / deployment lifecycle event",
        triggers: &[
            "scaled ",
            "pulled image",
            "created container",
            "killing container",
        ],
        is_noise: false,
    },
];

/// Returns the compiled k3s/Kubernetes rule set.
pub fn rules() -> &'static RuleSet {
    K3S_RULES.get_or_init(|| RuleSet::compile(K3S_ERROR_RULES, K3S_EVENT_RULES))
}

/// Parses klog, k3s journald, or kubectl log lines zero-copy.
pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    let bytes = raw.as_bytes();

    // klog format: `E1212 06:00:00.123456    1234 pod_workers.go:999] message`
    if bytes.len() > 20
        && matches!(bytes[0], b'I' | b'W' | b'E' | b'F')
        && bytes[1..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b' '
        && bytes[6..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b':'
    {
        let sev = match bytes[0] {
            b'F' => Severity::Critical,
            b'E' => Severity::Error,
            b'W' => Severity::Warning,
            _ => Severity::Info,
        };
        if let Some(bracket_end) = raw.find("] ") {
            let header = &raw[..bracket_end];
            let ts_end = header
                .find(' ')
                .and_then(|s1| header[s1 + 1..].find(' ').map(|s2| s1 + 1 + s2));
            let timestamp = ts_end.map(|end| &raw[1..end]);
            let component = header.rsplit_once(' ').map(|(_, file_ref)| file_ref);
            let message = raw[bracket_end + 2..].trim_start();
            return ParsedLine {
                timestamp,
                component,
                severity: sev,
                message,
                raw,
            };
        }
    }

    // logfmt / k3s containerd style: `time="..." level=error msg="..."`
    let severity = if contains_ascii_ignore_case(bytes, b"level=fatal")
        || contains_ascii_ignore_case(bytes, b"level=panic")
    {
        Severity::Critical
    } else if contains_ascii_ignore_case(bytes, b"level=error") {
        Severity::Error
    } else if contains_ascii_ignore_case(bytes, b"level=warn") {
        Severity::Warning
    } else if contains_ascii_ignore_case(bytes, b"level=info") {
        Severity::Info
    } else {
        infer_severity_from_text(raw)
    };

    let timestamp = extract_logfmt_time(raw);
    let component = extract_k3s_component(raw);

    ParsedLine {
        timestamp,
        component,
        severity,
        message: raw,
        raw,
    }
}

fn extract_logfmt_time(raw: &str) -> Option<&str> {
    let idx = raw.find("time=\"")?;
    let rest = &raw[idx + 6..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_k3s_component(raw: &str) -> Option<&str> {
    if let Some(idx) = raw.find("k3s[") {
        let end = raw[idx..].find(']')?;
        return Some(&raw[idx..idx + end + 1]);
    }
    if let Some(idx) = raw.find("pod=") {
        let rest = &raw[idx + 4..];
        let end = rest.find([' ', '"', ',']).unwrap_or(rest.len());
        if end > 0 {
            return Some(&rest[..end]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{parse_line, rules};
    use crate::source::Severity;

    #[test]
    fn parses_klog_header_and_matches_crashloop() {
        let line = "E1212 06:10:00.123456 42 pod_workers.go:999] Back-off restarting failed container web in pod web-7f8b (CrashLoopBackOff)";
        let parsed = parse_line(line);
        assert_eq!(parsed.severity, Severity::Error);
        assert_eq!(parsed.timestamp, Some("1212 06:10:00.123456"));
        assert_eq!(parsed.component, Some("pod_workers.go:999"));
        assert!(parsed.message.contains("CrashLoopBackOff"));

        let rule = rules().match_error(parsed.raw).expect("matches crashloop");
        assert_eq!(rule.id, "k3s_crash_loop");
    }

    #[test]
    fn matches_k3s_startup_and_noise() {
        let up = rules()
            .match_event("time=\"2026-12-12T06:00:00Z\" level=info msg=\"k3s is up and running\"")
            .expect("matches k3s ready");
        assert!(!up.is_noise);

        let noise = rules()
            .match_event("I1212 06:00:01.000000 1 controller.go:55] syncing deployment default/web")
            .expect("matches reconcile");
        assert!(noise.is_noise);
    }
}
