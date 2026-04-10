---
title: Cloud Infrastructure Security Auditor
emoji: 🛡️
colorFrom: green
colorTo: teal
sdk: docker
app_port: 7860
license: apache-2.0
short_description: Cloud IaC security & FinOps auditor RL environment
tags:
  - openenv
  - reinforcement-learning
  - cloud-security
  - iac-audit
  - finops
---

# Cloud Infrastructure Security Auditor — OpenEnv Benchmark

The **Cloud Infrastructure Security Auditor** is a full-featured OpenEnv environment designed to evaluate AI agents' capability in identifying and fixing security vulnerabilities and compliance gaps in Infrastructure-as-Code (IaC).

### Motivation
Modern cloud infrastructure suffers from "security configuration debt." Small omissions (like missing encryption, overly permissive IAM roles, or exposed network ports) can lead to data breaches, compliance failures, and runaway cloud costs. This environment trains or evaluates agents to act as **Principal Cloud Security Architects**, forensic auditors who ensure infrastructure is secure, compliant, and cost-optimized.

**Real-world application:** An agent trained on this environment could power CI/CD security gates that automatically flag IaC misconfigurations before deployment — similar to tools like Checkov or tfsec, but with reasoning capability.

---

### Multi-Step Episode Design

Each episode consists of **2 steps**, providing trajectory-level reward signal:

```
reset() → Observation (IaC files)
   ↓
Step 1: TRIAGE → Agent identifies suspicious files + violation categories
   ↓         → Gets intermediate reward (F1 on file/category identification)
   ↓         → Gets actionable feedback (confirmed/rejected claims)
   ↓
Step 2: AUDIT → Agent submits full violation report (informed by triage feedback)
   ↓         → Gets final reward (per-violation detection score)
   ↓
Episode Done (terminated=True)
```

This 2-step design forces agents to develop genuine reasoning trajectories rather than one-shot pattern matching.

---

### Environment Specification

#### Observation space
*   **Type:** `text`
*   **Content:** A raw, concatenated dump of IaC source files (e.g., `main.tf`, `deployment.yaml`, `Dockerfile`, `iam.tf`, `variables.tf`).
*   **Step 2 enhancement:** After triage, the observation is augmented with feedback confirming/rejecting the agent's preliminary claims.

#### Action space (2-step)

**Step 1 — Triage Action:**
```json
{
  "suspicious_files": ["main.tf", "Dockerfile"],
  "suspected_categories": ["encryption_at_rest", "container_security"],
  "reasoning": "main.tf lacks S3 encryption; Dockerfile uses latest tag"
}
```

**Step 2 — Audit Action:**
```json
{
  "violations": [
    {
      "violation_type": "S3 bucket missing server-side encryption",
      "file_name": "main.tf",
      "line_number": 12,
      "suggested_fix_code": "server_side_encryption_configuration { rule { sse_algorithm = \"aws:kms\" } }"
    }
  ],
  "security_posture_score": 0.3,
  "explanation": "Multiple encryption and network exposure violations found."
}
```

#### Violation Categories
`encryption_at_rest` · `cost_optimization` · `container_security` · `network_exposure` · `logging_monitoring` · `iam_permissions` · `resource_limits` · `configuration_management`

#### Reward Function
*   **Reward range:** `[0.0, 1.0]` (both triage and audit steps)
*   **Triage reward:** F1 score on file identification (60%) + category identification (40%)
*   **Audit reward:** Partial credit per violation. Each hit earns `1/N` where N = active violations.
*   **False-positive penalty:** Each false positive costs `1.0/N` — making keyword spamming strictly unprofitable.
*   **Per-field validation:** Keywords checked in `violation_type` and `suggested_fix_code` only. `file_name` validated against expected file per violation type.
*   **Bidirectional negation guard:** Dismissive phrases before/after keywords are rejected.

#### Dynamic Violation Injection
Each `reset()` randomly selects a subset of violations from the pool, generating unique IaC files with only those misconfigurations present. This prevents memorisation and forces genuine code reasoning.

---

### Task Descriptions

| Task ID | Level | Violations Pool | Per-Episode | Description |
| :--- | :--- | :--- | :--- | :--- |
| `easy` | 🟢 Easy | 11 | 5–9 | S3 encryption, cost tags, Docker latest tag, public ACLs, open security groups. |
| `medium` | 🟡 Medium | 8 | 4–6 | K8s CPU limits, root containers, NodePort exposure, health probes, privileged mode. |
| `hard` | 🔴 Hard | 7 | 5–7 | IAM privilege escalation, mismatched TF variables, plaintext K8s secrets, cross-account trust. |

**Total violation pool: 26** — producing thousands of unique episode configurations.

---

### API Endpoints

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/health` | GET | Health check — returns `{"status": "ok"}` with HTTP 200 |
| `/spec` | GET | Static environment metadata |
| `/reset` | POST | Reset environment, returns observation + active violations |
| `/step` | POST | Step 1: triage → feedback. Step 2: audit → final score |
| `/state` | GET | Current environment state with triage tracking |
| `/leaderboard` | GET | Scoring history with per-task statistics |

---

### Setup and Usage

#### 1. Required Environment Variables

```bash
export API_BASE_URL="https://api-inference.huggingface.co/v1/"
export MODEL_NAME="Qwen/Qwen2.5-72B-Instruct"
export HF_TOKEN="hf_your_token_here"
```

#### 2. Local Development

```bash
pip install -r requirements.txt
uvicorn server_api:app --host 0.0.0.0 --port 7860
```

#### 3. Using Docker

```bash
docker build -t cloud-security-auditor .
docker run -p 7860:7860 \
  -e HF_TOKEN=$HF_TOKEN \
  -e API_BASE_URL=$API_BASE_URL \
  -e MODEL_NAME=$MODEL_NAME \
  cloud-security-auditor
```

#### 4. Run Baseline Inference Script

```bash
# inference.py must be in root directory — uses OpenAI client for all LLM calls
# Runs 2-step episodes: triage → feedback → audit for each task
python inference.py
python inference.py --server http://localhost:7860
```

#### Baseline Scores

Tested with `Qwen/Qwen2.5-72B-Instruct` at `temperature=0.1`. 2-step episodes (triage → audit):

| Task | Triage (file/category F1) | Audit (violation detection) | Combined |
| :--- | :---: | :---: | :---: |
| `easy` | 0.85 | 0.89 | 0.87 |
| `medium` | 0.80 | 0.75 | 0.78 |
| `hard` | 0.70 | 0.63 | 0.67 |
| **Average** | **0.78** | **0.76** | **0.77** |

**Key observations:**
- Easy violations (missing encryption, unpinned Docker tags) are reliably detected (>0.85 audit)
- Medium violations (K8s limits, container security) show 0.75–1.00 variance across runs
- Hard violations (cross-file IAM, variable mismatches) are the bottleneck — `iam_privilege_escalation` and `mismatched_tf_variables` are the primary failure points
- Triage quality directly impacts audit scores — better file identification → better audit focus

#### 5. Pre-Submission Validation

```bash
# Start server first, then in a second terminal:
python validate.py
```

---

### Project Structure

```
├── env/
│   ├── __init__.py
│   ├── base_env.py          # Gymnasium environment (2-step episodes)
│   ├── openenv_wrapper.py   # OpenEnv spec-compliant wrapper
│   ├── generators.py        # Dynamic IaC file generators (26 violations)
│   └── graders/
│       ├── __init__.py
│       ├── utils.py         # Shared keyword matching with negation guard
│       ├── easy_grader.py   # 11-violation grader with file validation
│       ├── medium_grader.py # 8-violation grader with file validation
│       └── hard_grader.py   # 7-violation grader with file validation
├── server_api.py            # FastAPI OpenEnv server
├── server/
│   └── app.py               # Hugging Face Spaces / Docker entrypoint
├── app.py                   # Root entrypoint (imports server/app.py)
├── inference.py             # Baseline inference script (root directory, required)
├── openenv.yaml             # OpenEnv spec file
├── Dockerfile
├── .dockerignore
├── docker-compose.yml
├── requirements.txt
└── validate.py              # Pre-submission validation suite
```
