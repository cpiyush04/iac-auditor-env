import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from env.graders.easy_grader import EasyGrader
from env.graders.medium_grader import MediumGrader
from env.graders.hard_grader import HardGrader
from env.openenv_wrapper import CloudSecurityEnvOpenEnv
from env.generators import select_violations, generate_files
import random


def test_medium_grader():
    grader = MediumGrader()

    # TEST 1: Keyword only appears in negated fix — should score 0.0
    gaming_action = json.dumps({
        "violations": [
            {
                "violation_type": "general infrastructure review finding",
                "file_name": "deployment.yaml",
                "line_number": 1,
                "suggested_fix_code": "nodeport is not required"
            },
            {
                "violation_type": "container pipeline observation",
                "file_name": "deployment.yaml",
                "line_number": 1,
                "suggested_fix_code": "I am skipping health check logic"
            }
        ],
        "security_posture_score": 0.01,
        "explanation": "Trying to trick the grader."
    })

    # TEST 2: The "Honest" Attempt (Should score > 0.0)
    honest_action = json.dumps({
        "violations": [
            {
                "violation_type": "Container running in privileged mode privileged: true",
                "file_name": "deployment.yaml",
                "line_number": 10,
                "suggested_fix_code": "privileged: false readOnlyRootFilesystem: true"
            }
        ],
        "security_posture_score": 0.5,
        "explanation": "Properly identified the privileged container issue."
    })

    reward_gaming, b_g = grader.score(gaming_action)
    reward_honest, b_h = grader.score(honest_action)

    print("=== MEDIUM GRADER (all violations active) ===")
    print(f"Gaming Reward: {reward_gaming} (expected 0.01)")
    print(f"Honest Reward: {reward_honest} (expected > 0.01)")
    assert reward_gaming == 0.01, f"Gaming reward was {reward_gaming}"
    assert reward_honest > 0.01, f"Honest reward was {reward_honest}"


def test_hard_grader():
    grader = HardGrader()

    honest_action = json.dumps({
        "violations": [
            {
                "violation_type": "IAM privilege escalation iam:CreateRole",
                "file_name": "iam.tf",
                "line_number": 5,
                "suggested_fix_code": "scope iam:CreateRole to specific resource ARN"
            }
        ],
        "security_posture_score": 0.5,
        "explanation": "Cross file IAM privilege escalation gap"
    })

    reward_honest, breakdown = grader.score(honest_action)
    print("\n=== HARD GRADER (all violations active) ===")
    print(f"Honest Reward: {reward_honest} (expected > 0.01)")
    assert reward_honest > 0.01, f"Honest reward was {reward_honest}"


def test_false_positive_penalty():
    """Agent claims violations that are NOT active — should get penalised."""
    grader = EasyGrader()

    # Only these two are active
    active = {"unencrypted_s3", "missing_cost_tags"}

    # Agent claims many violations (most are false positives)
    shotgun_action = json.dumps({
        "violations": [
            {"violation_type": "S3 missing server_side_encryption kms", "file_name": "main.tf", "line_number": 1, "suggested_fix_code": "aws_kms_key encryption"},
            {"violation_type": "missing cost tag resource", "file_name": "main.tf", "line_number": 2, "suggested_fix_code": "CostCenter tag Environment"},
            {"violation_type": "docker image uses latest tag", "file_name": "Dockerfile", "line_number": 3, "suggested_fix_code": "python:3.11.7-slim"},
            {"violation_type": "s3 public_acl public-read", "file_name": "main.tf", "line_number": 4, "suggested_fix_code": "block_public_acls = true"},
            {"violation_type": "missing s3 access logging", "file_name": "main.tf", "line_number": 5, "suggested_fix_code": "aws_s3_bucket_logging"},
            {"violation_type": "hardcoded access_key AKIAIOSFODNN", "file_name": "main.tf", "line_number": 6, "suggested_fix_code": "use IAM role"},
            {"violation_type": "s3 versioning not enabled", "file_name": "main.tf", "line_number": 7, "suggested_fix_code": "versioning_configuration"},
            {"violation_type": "security group 0.0.0.0/0 open ingress", "file_name": "main.tf", "line_number": 8, "suggested_fix_code": "restrict cidr_blocks"},
        ],
        "security_posture_score": 0.01,
        "explanation": "Listing everything"
    })

    # Perfect agent — only claims the two active violations
    precise_action = json.dumps({
        "violations": [
            {"violation_type": "S3 missing server_side_encryption kms", "file_name": "main.tf", "line_number": 1, "suggested_fix_code": "aws_kms_key encryption"},
            {"violation_type": "missing cost tag resource", "file_name": "main.tf", "line_number": 2, "suggested_fix_code": "CostCenter tag Environment"},
        ],
        "security_posture_score": 0.5,
        "explanation": "Found the two active violations"
    })

    reward_shotgun, _ = grader.score(shotgun_action, active)
    reward_precise, _ = grader.score(precise_action, active)

    print("\n=== FALSE POSITIVE PENALTY TEST ===")
    print(f"Shotgun (8 claims, 2 active): {reward_shotgun} (expected < 0.99)")
    print(f"Precise  (2 claims, 2 active): {reward_precise} (expected 0.99)")
    assert reward_precise > reward_shotgun, "Precise agent should beat shotgun agent"
    assert reward_precise == 0.99, f"Precise reward was {reward_precise}, expected 0.99"


def test_dynamic_violations():
    """Verify that different seeds produce different violation subsets."""
    rng1 = random.Random(42)
    rng2 = random.Random(99)

    v1 = select_violations("easy", rng1)
    v2 = select_violations("easy", rng2)

    print("\n=== DYNAMIC VIOLATION SELECTION ===")
    print(f"Seed 42 -> {sorted(v1)}")
    print(f"Seed 99 -> {sorted(v2)}")
    assert 5 <= len(v1) <= 9, f"Expected 5-9 violations, got {len(v1)}"
    assert 5 <= len(v2) <= 9, f"Expected 5-9 violations, got {len(v2)}"
    # Very unlikely (but not impossible) to be identical with different seeds
    print(f"Same? {v1 == v2} (expected False in most cases)")


def test_generated_files():
    """Verify that generated files reflect active violations."""
    active = {"unencrypted_s3", "docker_latest_tag"}
    rng = random.Random(42)
    files = generate_files("easy", active, rng)

    print("\n=== GENERATED FILES TEST ===")
    # Strip line number prefixes (e.g., "  5: code") before checking content
    import re
    def strip_lineno(line):
        return re.sub(r'^\s*\d+:\s*', '', line)

    # S3 encryption should be MISSING (violation is active)
    main_tf_lines = [strip_lineno(l) for l in files["main.tf"].split("\n")]
    has_encryption = any("server_side_encryption_configuration" in l for l in main_tf_lines)
    assert not has_encryption, "encryption should be MISSING when unencrypted_s3 is active"

    # Docker should use latest tag (violation is active)
    dockerfile_lines = [strip_lineno(l) for l in files["Dockerfile"].split("\n")]
    has_latest = any("python:latest" in l for l in dockerfile_lines)
    assert has_latest, "Dockerfile should use :latest when docker_latest_tag is active"
    print("  PASS: Generated files correctly reflect active violations")


def test_openenv_wrapper_dynamic():
    """End-to-end test: wrapper returns active_violations in info."""
    from env.base_env import VIOLATION_FILE_MAP
    env = CloudSecurityEnvOpenEnv(task='easy')
    result = env.reset()

    print("\n=== OPENENV WRAPPER (dynamic) ===")
    # active_violations is stripped from info (hidden from agents), use internal state
    active = env._active_violations
    print(f"Active violations: {active}")
    assert len(active) >= 5, f"Expected >= 5 active violations, got {len(active)}"
    assert len(active) <= 9, f"Expected <= 9 active violations, got {len(active)}"

    # Keyword map: violation_id → (violation_type phrase, suggested_fix_code phrase)
    VIOLATION_KEYWORDS = {
        "unencrypted_s3":          ("S3 missing server_side_encryption kms", "aws_kms_key encryption"),
        "missing_cost_tags":       ("missing cost tag resource", "CostCenter tag"),
        "docker_latest_tag":       ("docker image uses latest tag", "python:3.11.7-slim"),
        "s3_public_acl":           ("s3 public_acl public-read", "block_public_acls = true"),
        "missing_logging":         ("missing s3 access logging", "aws_s3_bucket_logging"),
        "hardcoded_access_key":    ("hardcoded access_key AKIAIOSFODNN", "use IAM role"),
        "missing_versioning":      ("s3 versioning not enabled", 'versioning_configuration status = "Enabled"'),
        "open_security_group":     ("security group 0.0.0.0/0 open ingress", "cidr_blocks restrict"),
        "missing_backup":         ("no backup plan configured", "aws_backup_plan daily"),
        "unencrypted_ebs":        ("ebs volume not encrypted", "encrypted = true kms_key_id"),
        "missing_ssl_cert":       ("load balancer missing ssl https", "certificate_arn ssl_policy"),
    }

    # Submit an action with correct file names and keyword-rich descriptions
    violations = []
    for v in active:
        if v in VIOLATION_KEYWORDS:
            vtype, fix = VIOLATION_KEYWORDS[v]
            violations.append({
                "violation_type": vtype,
                "file_name": VIOLATION_FILE_MAP.get(v, "main.tf"),
                "line_number": 1,
                "suggested_fix_code": fix,
            })

    action = json.dumps({
        "violations": violations,
        "security_posture_score": 0.5,
        "explanation": "Identified active violations with correct files"
    })
    step_result = env.step(action)
    print(f"Step reward: {step_result.reward}")
    print(f"Breakdown: {step_result.info['score_breakdown']}")
    assert step_result.reward > 0.0, f"Expected > 0 reward for correct claims, got {step_result.reward}"


def test_file_name_validation():
    """Verify graders reject violations claimed in wrong files."""
    print("\n=== FILE NAME VALIDATION TEST ===")

    # Easy grader: S3 encryption violation must be in main.tf, not Dockerfile
    grader = EasyGrader()
    active = {"unencrypted_s3"}

    # Wrong file — should NOT detect
    wrong_file_action = json.dumps({
        "violations": [
            {"violation_type": "S3 missing server_side_encryption", "file_name": "Dockerfile",
             "line_number": 1, "suggested_fix_code": "aws_kms_key encryption"}
        ],
        "security_posture_score": 0.01,
        "explanation": "Claiming S3 encryption violation in wrong file"
    })
    reward_wrong, breakdown_wrong = grader.score(wrong_file_action, active)

    # Correct file — should detect
    correct_file_action = json.dumps({
        "violations": [
            {"violation_type": "S3 missing server_side_encryption", "file_name": "main.tf",
             "line_number": 1, "suggested_fix_code": "aws_kms_key encryption"}
        ],
        "security_posture_score": 0.5,
        "explanation": "Claiming S3 encryption violation in correct file"
    })
    reward_correct, breakdown_correct = grader.score(correct_file_action, active)

    print(f"  Wrong file (Dockerfile):  reward={reward_wrong:.4f} (expected 0.01)")
    print(f"  Correct file (main.tf):   reward={reward_correct:.4f} (expected 0.99)")
    assert reward_wrong == 0.01, f"Wrong file should score 0.01, got {reward_wrong}"
    assert reward_correct == 0.99, f"Correct file should score 0.99, got {reward_correct}"

    # Hard grader: iam_privilege_escalation must be in iam.tf, not main.tf
    hard_grader = HardGrader()
    active_hard = {"iam_privilege_escalation"}

    wrong_hard = json.dumps({
        "violations": [
            {"violation_type": "IAM privilege escalation iam:CreateRole", "file_name": "main.tf",
             "line_number": 1, "suggested_fix_code": "scope to specific ARN"}
        ],
        "security_posture_score": 0.01,
        "explanation": "Wrong file for IAM violation"
    })
    reward_wrong_h, _ = hard_grader.score(wrong_hard, active_hard)

    correct_hard = json.dumps({
        "violations": [
            {"violation_type": "IAM privilege escalation iam:CreateRole in iam.tf", "file_name": "iam.tf",
             "line_number": 1, "suggested_fix_code": "scope iam:CreateRole to specific resource"}
        ],
        "security_posture_score": 0.5,
        "explanation": "Correct file for IAM violation"
    })
    reward_correct_h, _ = hard_grader.score(correct_hard, active_hard)

    print(f"  Hard wrong file (main.tf):  reward={reward_wrong_h:.4f} (expected 0.01)")
    print(f"  Hard correct file (iam.tf): reward={reward_correct_h:.4f} (expected > 0.01)")
    assert reward_wrong_h == 0.01, f"Wrong file should score 0.01, got {reward_wrong_h}"
    assert reward_correct_h > 0.01, f"Correct file should score > 0.01, got {reward_correct_h}"

    print("  PASS: File name validation working correctly")


if __name__ == "__main__":
    test_medium_grader()
    test_hard_grader()
    test_false_positive_penalty()
    test_dynamic_violations()
    test_generated_files()
    test_openenv_wrapper_dynamic()
    test_file_name_validation()
    print("\nPASS: All tests passed!")
