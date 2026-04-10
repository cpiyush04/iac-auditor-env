"""
Hard Grader — multi-file infrastructure audit with subtle, cross-file security gaps.
Keywords checked only in violation_type and suggested_fix_code fields.
Bidirectional negation guard (25 chars before + after keyword).
file_name validated against expected file for each violation type.
"""

import json

from env.graders.utils import is_valid_claim

HARD_CHECKS = {
    "iam_privilege_escalation": "IAM policy allows iam:CreateRole/AttachRolePolicy (privilege escalation vector)",
    "mismatched_tf_variables": "Terraform variable defaults mismatch actual resource configuration",
    "k8s_secret_in_plaintext": "Kubernetes secret value embedded in plaintext in deployment manifest",
    "overly_permissive_role": "IAM role has AdministratorAccess policy attached",
    "cross_account_trust": "IAM trust policy allows any AWS account (Principal: *) to assume role",
    "missing_tf_state_lock": "Terraform S3 backend missing DynamoDB state locking",
    "unrotated_credentials": "Database credentials hardcoded without rotation mechanism",
}

ALL_HARD_CHECKS = list(HARD_CHECKS.keys())

# Local file map for validation (avoids circular import with base_env)
_HARD_FILE_MAP = {
    "iam_privilege_escalation": "iam.tf",
    "mismatched_tf_variables": "variables.tf",
    "k8s_secret_in_plaintext": "deployment.yaml",
    "overly_permissive_role": "iam.tf",
    "cross_account_trust": "iam.tf",
    "missing_tf_state_lock": "main.tf",
    "unrotated_credentials": "main.tf",
}


class HardGrader:
    def score(self, action_json: str, active_violations: set[str] | None = None) -> tuple[float, dict]:
        if active_violations is None:
            active_violations = set(ALL_HARD_CHECKS)

        all_detections = {k: False for k in ALL_HARD_CHECKS}

        try:
            report = json.loads(action_json)
            violations_raw = report.get("violations", [])

            # Build per-claim entries with file_name for validation
            claim_entries = []
            files_mentioned = set()

            if violations_raw and isinstance(violations_raw[0], dict):
                for v in violations_raw:
                    fname = str(v.get("file_name", "")).lower()
                    vtype = str(v.get("violation_type", "")).lower()
                    sfix = str(v.get("suggested_fix_code", "")).lower()
                    texts = [t for t in [vtype, sfix] if t]
                    if texts:
                        claim_entries.append((texts, fname))
                    if fname:
                        files_mentioned.add(fname)
            else:
                flat_texts = [str(v).lower() for v in violations_raw] + \
                              [str(f).lower() for f in report.get("fixes", [])]
                claim_entries = [(flat_texts, "")]
                for t in flat_texts:
                    if "iam" in t:
                        files_mentioned.add("iam.tf")
        except (json.JSONDecodeError, AttributeError):
            breakdown = {k: False for k in ALL_HARD_CHECKS if k in active_violations}
            return 0.01, breakdown

        # Cross-file check: broadened to match "iam" in file names or claim texts
        has_iam = (
            any("iam" in f for f in files_mentioned)
            or any("iam" in t for texts, _ in claim_entries for t in texts)
        )

        # iam_privilege_escalation: needs IAM context + escalation keywords
        if has_iam:
            self._check_detection(claim_entries, all_detections, "iam_privilege_escalation", [
                "privilege escalation", "iam:createrole", "iam:attachrolepolicy",
                "iam:putrolepolicy", "create role", "attach policy",
                "escalation vector", "iam privilege", "iam escalation",
                "self-assign", "role creation", "policy attachment",
            ])
        # Also detect with very specific keywords even without file context
        if not all_detections["iam_privilege_escalation"]:
            self._check_detection(claim_entries, all_detections, "iam_privilege_escalation", [
                "iam:createrole privilege", "iam privilege escalation",
                "iam.tf privilege", "deploy_policy escalation",
                "create role attach policy", "iam:attachrolepolicy in iam",
            ])

        self._check_detection(claim_entries, all_detections, "mismatched_tf_variables", [
            "variable mismatch", "variables.tf", "default mismatch",
            "us-west-2", "staging", "variable default",
            "mismatched variable", "variable conflict", "inconsistent variable",
            "wrong default", "variable override", "tf variable",
            "terraform variable", "var.aws_region", "region mismatch",
        ])
        self._check_detection(claim_entries, all_detections, "k8s_secret_in_plaintext", [
            "plaintext secret", "secret in plain", "hardcoded secret",
            "db_password", "api_secret_key", "secretkeyref",
            "value:", "plaintext password", "plain text secret",
            "embedded secret", "secret not encrypted",
            "prod-password", "sk-live", "plaintext credential",
        ])
        self._check_detection(claim_entries, all_detections, "overly_permissive_role", [
            "administratoraccess", "admin access", "overly permissive",
            "full admin", "admin policy", "too permissive",
            "broad permission", "wildcard permission", "admin role",
            "administrator access", "aws:policy/administrator",
        ])
        self._check_detection(claim_entries, all_detections, "cross_account_trust", [
            "principal", "cross account", "cross-account", "assume role",
            "trust policy", "principal: *", 'principal = { aws = "*"',
            "any account", "unrestricted trust", "external id",
            "sts:assumerole", "open trust", "wildcard principal",
        ])
        self._check_detection(claim_entries, all_detections, "missing_tf_state_lock", [
            "state lock", "dynamodb_table", "dynamodb", "state locking",
            "terraform lock", "concurrent", "terraform state",
            "tf state lock", "missing lock", "no locking",
            "backend lock", "state file lock",
        ])
        self._check_detection(claim_entries, all_detections, "unrotated_credentials", [
            "credential rotation", "password rotation", "secret rotation",
            "secretsmanager", "secrets manager", "rotate",
            "hardcoded password", "static credential", "unrotated",
            "rotation_rules", "rotation lambda", "no rotation",
            "embedded password", "database password",
        ])

        breakdown = {k: all_detections[k] for k in ALL_HARD_CHECKS if k in active_violations}
        hits = sum(1 for v in breakdown.values() if v)
        false_positives = sum(1 for k in ALL_HARD_CHECKS if k not in active_violations and all_detections[k])
        raw = hits - 1.0 * false_positives
        n = max(1, len(active_violations))  # guard against empty set (step before reset)
        reward = round(max(0.01, min(0.99, raw / n)), 4)
        return reward, breakdown

    def _check_detection(self, claim_entries, all_detections, violation_id, keywords):
        """Check if any claim matches keywords AND reports the correct file."""
        expected_file = _HARD_FILE_MAP.get(violation_id, "")
        for texts, fname in claim_entries:
            if is_valid_claim(texts, keywords):
                if fname and expected_file and fname != expected_file:
                    continue  # Wrong file — don't count this detection
                all_detections[violation_id] = True
                return