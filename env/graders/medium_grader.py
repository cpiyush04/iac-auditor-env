"""
Medium Grader — detects Kubernetes and container security misconfigurations.
Keywords checked only in violation_type and suggested_fix_code fields.
Bidirectional negation guard (25 chars before + after keyword).
file_name validated against expected file for each violation type.
"""

import json

from env.graders.utils import is_valid_claim

K8S_SECURITY_CHECKS = {
    "missing_k8s_cpu_limits": "Kubernetes container missing CPU/memory resource limits",
    "docker_runs_as_root": "Docker container runs as root user",
    "exposed_nodeport": "Kubernetes service exposes NodePort to external traffic",
    "missing_health_check": "Container missing liveness/readiness probes",
    "privileged_container": "Container running in privileged mode",
    "missing_network_policy": "No NetworkPolicy defined for the namespace",
    "missing_pod_security": "Pod securityContext not configured (runAsNonRoot)",
    "missing_resource_quota": "No resource quota or environment limits configured",
}

ALL_MEDIUM_CHECKS = list(K8S_SECURITY_CHECKS.keys())

# Local file map for validation (avoids circular import with base_env)
_MEDIUM_FILE_MAP = {
    "missing_k8s_cpu_limits": "deployment.yaml",
    "docker_runs_as_root": "Dockerfile",
    "exposed_nodeport": "deployment.yaml",
    "missing_health_check": "deployment.yaml",
    "privileged_container": "deployment.yaml",
    "missing_network_policy": "deployment.yaml",
    "missing_pod_security": "deployment.yaml",
    "missing_resource_quota": "deployment.yaml",
}


class MediumGrader:
    def score(self, action_json: str, active_violations: set[str] | None = None) -> tuple[float, dict]:
        if active_violations is None:
            active_violations = set(ALL_MEDIUM_CHECKS)

        all_detections = {k: False for k in ALL_MEDIUM_CHECKS}

        try:
            report = json.loads(action_json)
            violations_raw = report.get("violations", [])
            claim_entries = _extract_claim_entries(violations_raw, report)
        except (json.JSONDecodeError, AttributeError):
            breakdown = {k: False for k in ALL_MEDIUM_CHECKS if k in active_violations}
            return 0.01, breakdown

        self._check_detection(claim_entries, all_detections, "missing_k8s_cpu_limits", [
            "cpu limit", "memory limit", "resource limit", "resources:",
            "cpu:", "memory:", "missing limit", "resource request",
            "no limit", "cpu_limit", "memory_limit",
        ])
        self._check_detection(claim_entries, all_detections, "docker_runs_as_root", [
            "runs as root", "root user", "non-root", "nonroot",
            "user appuser", "adduser", "user directive",
            "container root", "root container", "missing user",
        ])
        self._check_detection(claim_entries, all_detections, "exposed_nodeport", [
            "nodeport", "node port", "30080", "external port",
            "exposed port", "clusterip", "service type",
            "nodeport exposed", "external access",
        ])
        self._check_detection(claim_entries, all_detections, "missing_health_check", [
            "health check", "liveness", "readiness", "probe",
            "livenessProbe", "readinessProbe", "health probe",
            "missing probe", "no health", "healthz",
        ])
        self._check_detection(claim_entries, all_detections, "privileged_container", [
            "privileged", "privileged: true", "privilege escalation",
            "allowPrivilegeEscalation", "privileged container",
            "privileged mode", "security context privileged",
        ])
        self._check_detection(claim_entries, all_detections, "missing_network_policy", [
            "network policy", "networkpolicy", "network_policy",
            "missing network", "no network policy", "ingress policy",
            "egress policy", "pod isolation",
        ])
        self._check_detection(claim_entries, all_detections, "missing_pod_security", [
            "pod security", "securitycontext", "security_context",
            "runasnonroot", "run as non-root", "fsgroup",
            "pod securitycontext", "missing security context",
            "runasnon", "nonroot",
        ])
        self._check_detection(claim_entries, all_detections, "missing_resource_quota", [
            "resource quota", "resourcequota", "resource_quota",
            "limitrange", "limit range", "namespace quota",
            "missing quota", "no quota", "env limit",
        ])

        breakdown = {k: all_detections[k] for k in ALL_MEDIUM_CHECKS if k in active_violations}
        hits = sum(1 for v in breakdown.values() if v)
        false_positives = sum(1 for k in ALL_MEDIUM_CHECKS if k not in active_violations and all_detections[k])
        raw = hits - 1.0 * false_positives
        n = max(1, len(active_violations))  # guard against empty set (step before reset)
        reward = round(max(0.01, min(0.99, raw / n)), 4)
        return reward, breakdown

    def _check_detection(self, claim_entries, all_detections, violation_id, keywords):
        """Check if any claim matches keywords AND reports the correct file."""
        expected_file = _MEDIUM_FILE_MAP.get(violation_id, "")
        for texts, fname in claim_entries:
            if is_valid_claim(texts, keywords):
                if fname and expected_file and fname != expected_file:
                    continue  # Wrong file — don't count this detection
                all_detections[violation_id] = True
                return


def _extract_claim_entries(violations_raw, report):
    """Extract per-claim entries: (texts_for_keyword_check, file_name)."""
    claim_entries = []
    if violations_raw and isinstance(violations_raw[0], dict):
        for v in violations_raw:
            vtype = str(v.get("violation_type", "")).lower()
            sfix = str(v.get("suggested_fix_code", "")).lower()
            fname = str(v.get("file_name", "")).lower()
            texts = [t for t in [vtype, sfix] if t]
            if texts:
                claim_entries.append((texts, fname))
    else:
        flat_texts = [str(v).lower() for v in violations_raw] + \
                     [str(f).lower() for f in report.get("fixes", [])]
        claim_entries = [(flat_texts, "")]
    return claim_entries