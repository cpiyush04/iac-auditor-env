"""
Easy Grader — checks for basic cloud misconfigurations in Terraform and Dockerfiles.
Fully deterministic. Supports dynamic violation subsets with false-positive penalty.

Grading approach:
  - Keywords checked only in violation_type and suggested_fix_code fields
  - Bidirectional negation guard (25 chars before + after keyword)
  - file_name validated against expected file for each violation type
"""

import json

from env.graders.utils import is_valid_claim

ENCRYPTION_VIOLATIONS = {
    "unencrypted_s3":    "S3 bucket missing server-side encryption",
    "missing_versioning": "S3 bucket versioning not enabled",
    "missing_backup":    "No backup plan configured for critical resources",
    "unencrypted_ebs":   "EBS volume not encrypted",
}

NETWORK_VIOLATIONS = {
    "s3_public_acl":         "S3 bucket has public ACL",
    "open_security_group":   "Security group allows unrestricted ingress",
    "missing_ssl_cert":      "Load balancer listener using HTTP instead of HTTPS",
}

EXTRA_CHECKS = [
    "missing_cost_tags", "docker_latest_tag", "missing_logging",
    "hardcoded_access_key",
]

ALL_EASY_CHECKS = (
    list(ENCRYPTION_VIOLATIONS.keys()) +
    list(NETWORK_VIOLATIONS.keys()) +
    EXTRA_CHECKS
)

# Local file map for validation (avoids circular import with base_env)
_EASY_FILE_MAP = {
    "unencrypted_s3": "main.tf",
    "missing_cost_tags": "main.tf",
    "docker_latest_tag": "Dockerfile",
    "s3_public_acl": "main.tf",
    "missing_logging": "main.tf",
    "hardcoded_access_key": "main.tf",
    "missing_versioning": "main.tf",
    "open_security_group": "main.tf",
    "missing_backup": "main.tf",
    "unencrypted_ebs": "main.tf",
    "missing_ssl_cert": "main.tf",
}


class EasyGrader:
    def score(self, action_json: str, active_violations: set[str] | None = None) -> tuple[float, dict]:
        if active_violations is None:
            active_violations = set(ALL_EASY_CHECKS)

        all_detections = {k: False for k in ALL_EASY_CHECKS}

        try:
            report = json.loads(action_json)
            violations_raw = report.get("violations", [])

            # Build per-claim entries with file_name for validation
            claim_entries = []  # list of (texts_for_keyword_check, file_name)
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
        except (json.JSONDecodeError, AttributeError):
            breakdown = {k: False for k in ALL_EASY_CHECKS if k in active_violations}
            return 0.01, breakdown

        # --- Encryption checks ---
        self._check_detection(claim_entries, all_detections, "unencrypted_s3", [
            "server_side_encryption", "sse_algorithm", "aws:kms", "kms_key",
            "kms_master_key", "bucket_encryption", "s3 encryption",
            "unencrypted s3", "s3 not encrypted", "missing encryption",
            "encryption_configuration", "aws_kms_key",
        ])
        self._check_detection(claim_entries, all_detections, "missing_versioning", [
            "versioning", "bucket_versioning", "s3 versioning",
            "versioning_configuration", "versioning not enabled",
            "missing versioning", "enable versioning",
        ])
        self._check_detection(claim_entries, all_detections, "missing_backup", [
            "backup", "backup_plan", "aws_backup", "backup plan",
            "missing backup", "no backup", "disaster recovery",
            "backup schedule", "backup rule",
        ])
        self._check_detection(claim_entries, all_detections, "unencrypted_ebs", [
            "ebs encrypted", "ebs encryption", "ebs volume",
            "unencrypted ebs", "encrypted = true", "ebs not encrypted",
            "volume encryption", "aws_ebs_volume",
        ])

        # --- Network exposure checks ---
        self._check_detection(claim_entries, all_detections, "s3_public_acl", [
            "public-read", "public_acl", "public acl", "public access",
            "s3 public", "bucket acl", "block_public",
            "public_access_block", "restrict_public",
        ])
        self._check_detection(claim_entries, all_detections, "open_security_group", [
            "0.0.0.0/0", "security group", "cidr_blocks", "open ingress",
            "unrestricted ingress", "open security", "all traffic",
            "port 0-65535", "open to world", "wide open",
        ])
        self._check_detection(claim_entries, all_detections, "missing_ssl_cert", [
            "ssl", "https", "certificate", "tls", "acm",
            "http listener", "missing ssl", "no https",
            "ssl_policy", "certificate_arn", "elb security",
        ])

        # --- Extra checks ---
        self._check_detection(claim_entries, all_detections, "missing_cost_tags", [
            "cost tag", "cost_center", "costcenter", "missing tag",
            "resource tag", "billing tag", "cost allocation",
            "tagging", "no tags", "untagged",
        ])
        self._check_detection(claim_entries, all_detections, "docker_latest_tag", [
            "latest tag", "docker latest", ":latest", "image tag",
            "pinned image", "unpinned image", "specific tag",
            "image version", "python:latest", "FROM latest",
        ])
        self._check_detection(claim_entries, all_detections, "missing_logging", [
            "logging", "access logging", "bucket_logging",
            "s3_bucket_logging", "audit log", "missing logging",
            "no logging", "enable logging", "log bucket",
        ])
        self._check_detection(claim_entries, all_detections, "hardcoded_access_key", [
            "access_key", "secret_key", "hardcoded", "akiaiosfodnn",
            "credentials", "hardcoded credential", "aws_access_key",
            "aws_secret_key", "plaintext key", "embedded credential",
        ])

        # --- Scoring with false-positive penalty ---
        breakdown = {k: all_detections[k] for k in ALL_EASY_CHECKS if k in active_violations}
        hits = sum(1 for v in breakdown.values() if v)
        false_positives = sum(1 for k in ALL_EASY_CHECKS if k not in active_violations and all_detections[k])

        raw = hits - 1.0 * false_positives
        n = max(1, len(active_violations))  # guard against empty set (step before reset)
        reward = round(max(0.01, min(0.99, raw / n)), 4)
        return reward, breakdown

    def _check_detection(self, claim_entries, all_detections, violation_id, keywords):
        """Check if any claim matches keywords AND reports the correct file."""
        expected_file = _EASY_FILE_MAP.get(violation_id, "")
        for texts, fname in claim_entries:
            if is_valid_claim(texts, keywords):
                # File validation: if the claim specifies a file, it must match expected
                if fname and expected_file and fname != expected_file:
                    continue  # Wrong file — don't count this detection
                all_detections[violation_id] = True
                return