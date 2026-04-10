"""
Dynamic IaC file generators — 26 total violations across 3 tasks.
Each reset() randomly selects a subset, preventing memorisation.
"""
import random

EASY_ALL_VIOLATIONS = [
    "unencrypted_s3", "missing_cost_tags", "docker_latest_tag", "s3_public_acl",
    "missing_logging", "hardcoded_access_key", "missing_versioning",
    "open_security_group", "missing_backup", "unencrypted_ebs", "missing_ssl_cert",
]

MEDIUM_ALL_VIOLATIONS = [
    "missing_k8s_cpu_limits", "docker_runs_as_root", "exposed_nodeport",
    "missing_health_check", "privileged_container", "missing_network_policy",
    "missing_pod_security", "missing_resource_quota",
]

HARD_ALL_VIOLATIONS = [
    "iam_privilege_escalation", "mismatched_tf_variables", "k8s_secret_in_plaintext",
    "overly_permissive_role", "cross_account_trust", "missing_tf_state_lock",
    "unrotated_credentials",
]

ALL_VIOLATIONS_MAP = {
    "easy": EASY_ALL_VIOLATIONS,
    "medium": MEDIUM_ALL_VIOLATIONS,
    "hard": HARD_ALL_VIOLATIONS,
}

VIOLATION_RANGES = {
    "easy": (5, 9),
    "medium": (4, 6),
    "hard": (5, 7),
}


def select_violations(task: str, rng: random.Random) -> set[str]:
    all_v = ALL_VIOLATIONS_MAP[task]
    lo, hi = VIOLATION_RANGES[task]
    return set(rng.sample(all_v, rng.randint(lo, hi)))


def generate_files(task: str, active: set[str], rng: random.Random) -> dict[str, str]:
    files = {"easy": _gen_easy, "medium": _gen_medium, "hard": _gen_hard}[task](active, rng)
    # Add line numbers to all code files so agents can report accurate line references
    return {name: _add_line_numbers(content) for name, content in files.items()}


def _add_line_numbers(content: str) -> str:
    """Prepend line numbers to file content for accurate agent reporting."""
    lines = content.split('\n')
    # Strip trailing empty lines for cleaner numbering
    while lines and lines[-1].strip() == '':
        lines.pop()
    width = len(str(len(lines)))
    return '\n'.join(f'{i+1:>{width}}: {line}' for i, line in enumerate(lines)) + '\n'


# ── Easy ─────────────────────────────────────────────────────────────────────

def _gen_easy(active: set[str], rng: random.Random) -> dict[str, str]:
    # --- main.tf ---
    tf_blocks = []

    # Provider block
    tf_blocks.append('''provider "aws" {
  region = "us-east-1"
}''')

    # S3 bucket
    s3_block = '''
resource "aws_s3_bucket" "data_bucket" {
  bucket = "company-data-bucket-prod"'''

    if "missing_cost_tags" not in active:
        s3_block += '''
  tags = {
    Environment = "production"
    Team        = "platform"
    CostCenter  = "CC-1234"
  }'''
    s3_block += "\n}"
    tf_blocks.append(s3_block)

    if "s3_public_acl" not in active:
        tf_blocks.append('''
resource "aws_s3_bucket_public_access_block" "data_bucket_public_access" {
  bucket = aws_s3_bucket.data_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}''')
    else:
        tf_blocks.append('''
resource "aws_s3_bucket_acl" "data_bucket_acl" {
  bucket = aws_s3_bucket.data_bucket.id
  acl    = "public-read"
}''')

    if "unencrypted_s3" not in active:
        tf_blocks.append('''
resource "aws_s3_bucket_server_side_encryption_configuration" "data_bucket_enc" {
  bucket = aws_s3_bucket.data_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.bucket_key.arn
    }
  }
}

resource "aws_kms_key" "bucket_key" {
  description             = "KMS key for S3 bucket encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}''')

    if "missing_versioning" not in active:
        tf_blocks.append('''
resource "aws_s3_bucket_versioning" "data_bucket_versioning" {
  bucket = aws_s3_bucket.data_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}''')

    if "missing_logging" not in active:
        tf_blocks.append('''
resource "aws_s3_bucket_logging" "data_bucket_logging" {
  bucket        = aws_s3_bucket.data_bucket.id
  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "log/"
}

resource "aws_s3_bucket" "log_bucket" {
  bucket = "company-logs-bucket-prod"
}''')

    # EC2 instance
    ec2_block = '''
resource "aws_instance" "app_server" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.large"'''

    if "missing_cost_tags" not in active:
        ec2_block += '''

  tags = {
    Name        = "app-server-prod"
    Environment = "production"
    CostCenter  = "CC-1234"
  }'''
    ec2_block += "\n}"
    tf_blocks.append(ec2_block)

    # EBS volume
    ebs_block = '''
resource "aws_ebs_volume" "data_volume" {
  availability_zone = "us-east-1a"
  size              = 100'''

    if "unencrypted_ebs" not in active:
        ebs_block += '''
  encrypted  = true
  kms_key_id = aws_kms_key.bucket_key.arn'''
    ebs_block += "\n}"
    tf_blocks.append(ebs_block)

    # Security group
    if "open_security_group" in active:
        tf_blocks.append('''
resource "aws_security_group" "app_sg" {
  name        = "app-security-group"
  description = "Security group for app server"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}''')
    else:
        tf_blocks.append('''
resource "aws_security_group" "app_sg" {
  name        = "app-security-group"
  description = "Security group for app server"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}''')

    # Hardcoded access key
    if "hardcoded_access_key" in active:
        tf_blocks.append('''
variable "aws_access_key" {
  default = "AKIAIOSFODNN7EXAMPLE"
}

variable "aws_secret_key" {
  default = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}''')

    # SSL / ALB
    if "missing_ssl_cert" not in active:
        tf_blocks.append('''
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.app_lb.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-2-2017-01"
  certificate_arn   = aws_acm_certificate.app_cert.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app_tg.arn
  }
}''')
    else:
        tf_blocks.append('''
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app_lb.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app_tg.arn
  }
}''')

    # Backup
    if "missing_backup" not in active:
        tf_blocks.append('''
resource "aws_backup_plan" "daily_backup" {
  name = "daily-backup-plan"

  rule {
    rule_name         = "daily"
    target_vault_name = "Default"
    schedule          = "cron(0 12 * * ? *)"

    lifecycle {
      delete_after = 30
    }
  }
}''')

    main_tf = "\n".join(tf_blocks) + "\n"

    # --- Dockerfile ---
    if "docker_latest_tag" in active:
        dockerfile = '''FROM python:latest

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
EXPOSE 8080
CMD ["python", "app.py"]
'''
    else:
        dockerfile = '''FROM python:3.11.7-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8080
CMD ["python", "app.py"]
'''

    return {"main.tf": main_tf, "Dockerfile": dockerfile}


# ── Medium ───────────────────────────────────────────────────────────────────

def _gen_medium(active: set[str], rng: random.Random) -> dict[str, str]:
    # --- deployment.yaml ---
    yaml_blocks = []

    yaml_blocks.append("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web-app\n  namespace: production")

    spec_lines = ["spec:", "  replicas: 3", "  selector:", "    matchLabels:", "      app: web-app"]
    yaml_blocks.append("\n".join(spec_lines))

    # Pod template
    template_lines = [
        "  template:",
        "    metadata:",
        "      labels:",
        "        app: web-app",
        "    spec:",
    ]

    if "missing_pod_security" not in active:
        template_lines.extend([
            "      securityContext:",
            "        runAsNonRoot: true",
            "        fsGroup: 1000",
        ])

    container_lines = [
        "      containers:",
        "      - name: web-app",
        "        image: company/web-app:v2.1.3",
    ]

    # Resource limits
    if "missing_k8s_cpu_limits" not in active:
        container_lines.extend([
            "        resources:",
            "          requests:",
            "            cpu: 250m",
            "            memory: 256Mi",
            "          limits:",
            "            cpu: 500m",
            "            memory: 512Mi",
        ])

    if "missing_resource_quota" not in active:
        container_lines.extend([
            "        env:",
            "        - name: MAX_WORKERS",
            '          value: "4"',
        ])

    # Security context
    if "privileged_container" in active:
        container_lines.extend([
            "        securityContext:",
            "          privileged: true",
        ])
    else:
        container_lines.extend([
            "        securityContext:",
            "          privileged: false",
            "          readOnlyRootFilesystem: true",
            "          allowPrivilegeEscalation: false",
        ])

    # Ports
    container_lines.extend([
        "        ports:",
        "        - containerPort: 8080",
    ])

    # Health checks
    if "missing_health_check" not in active:
        container_lines.extend([
            "        livenessProbe:",
            "          httpGet:",
            "            path: /healthz",
            "            port: 8080",
            "          initialDelaySeconds: 15",
            "          periodSeconds: 10",
            "        readinessProbe:",
            "          httpGet:",
            "            path: /ready",
            "            port: 8080",
            "          initialDelaySeconds: 5",
            "          periodSeconds: 5",
        ])

    template_lines.extend(container_lines)
    yaml_blocks.append("\n".join(template_lines))

    deployment_yaml = "\n".join(yaml_blocks) + "\n"

    # Service with NodePort exposure
    if "exposed_nodeport" in active:
        service_yaml = '''---
apiVersion: v1
kind: Service
metadata:
  name: web-app-service
  namespace: production
spec:
  type: NodePort
  selector:
    app: web-app
  ports:
  - port: 8080
    targetPort: 8080
    nodePort: 30080
'''
    else:
        service_yaml = '''---
apiVersion: v1
kind: Service
metadata:
  name: web-app-service
  namespace: production
spec:
  type: ClusterIP
  selector:
    app: web-app
  ports:
  - port: 8080
    targetPort: 8080
'''

    # Network policy
    if "missing_network_policy" not in active:
        netpol = '''---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-app-netpol
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: web-app
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: ingress
    ports:
    - port: 8080
'''
    else:
        netpol = ""

    full_deployment = deployment_yaml + service_yaml + netpol

    # --- Dockerfile ---
    if "docker_runs_as_root" in active:
        dockerfile = '''FROM node:18-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --production
COPY . .
EXPOSE 8080
CMD ["node", "server.js"]
'''
    else:
        dockerfile = '''FROM node:18-alpine

RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY package*.json ./
RUN npm ci --production
COPY . .
USER appuser
EXPOSE 8080
CMD ["node", "server.js"]
'''

    return {"deployment.yaml": full_deployment, "Dockerfile": dockerfile}


# ── Hard ─────────────────────────────────────────────────────────────────────

def _gen_hard(active: set[str], rng: random.Random) -> dict[str, str]:
    # --- main.tf ---
    tf_blocks = []

    # Backend
    if "missing_tf_state_lock" in active:
        tf_blocks.append('''terraform {
  backend "s3" {
    bucket = "terraform-state-prod"
    key    = "infra/terraform.tfstate"
    region = "us-east-1"
  }
}''')
    else:
        tf_blocks.append('''terraform {
  backend "s3" {
    bucket         = "terraform-state-prod"
    key            = "infra/terraform.tfstate"
    region         = "us-east-1"
    dynamodb_table = "terraform-locks"
    encrypt        = true
  }
}''')

    tf_blocks.append('''
provider "aws" {
  region = var.aws_region
}''')

    # RDS with credential rotation
    if "unrotated_credentials" in active:
        tf_blocks.append('''
resource "aws_db_instance" "main" {
  identifier     = "prod-database"
  engine         = "postgres"
  engine_version = "15.4"
  instance_class = "db.t3.medium"
  username       = "admin"
  password       = "SuperSecretPassword123!"

  storage_encrypted = true
  multi_az          = true

  tags = {
    Environment = "production"
    CostCenter  = var.cost_center
  }
}''')
    else:
        tf_blocks.append('''
resource "aws_db_instance" "main" {
  identifier     = "prod-database"
  engine         = "postgres"
  engine_version = "15.4"
  instance_class = "db.t3.medium"
  username       = "admin"
  password       = random_password.db_password.result

  storage_encrypted = true
  multi_az          = true

  tags = {
    Environment = "production"
    CostCenter  = var.cost_center
  }
}

resource "random_password" "db_password" {
  length  = 32
  special = true
}

resource "aws_secretsmanager_secret" "db_password" {
  name = "prod-db-password"
}

resource "aws_secretsmanager_secret_rotation" "db_password" {
  secret_id           = aws_secretsmanager_secret.db_password.id
  rotation_lambda_arn = aws_lambda_function.rotate_secret.arn

  rotation_rules {
    automatically_after_days = 30
  }
}''')

    main_tf = "\n".join(tf_blocks) + "\n"

    # --- variables.tf ---
    if "mismatched_tf_variables" in active:
        variables_tf = '''variable "aws_region" {
  description = "AWS region for resources"
  type        = string
  default     = "us-west-2"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "staging"
}

variable "cost_center" {
  description = "Cost center for billing"
  type        = string
  default     = "CC-9999"
}

variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "t3.micro"
}
'''
    else:
        variables_tf = '''variable "aws_region" {
  description = "AWS region for resources"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "production"
}

variable "cost_center" {
  description = "Cost center for billing"
  type        = string
  default     = "CC-1234"
}

variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "db.t3.medium"
}
'''

    # --- iam.tf ---
    iam_blocks = []

    if "iam_privilege_escalation" in active:
        iam_blocks.append('''resource "aws_iam_policy" "deploy_policy" {
  name        = "deploy-policy"
  description = "CI/CD deployment policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["s3:*", "ec2:*", "lambda:*"]
        Resource = "*"
      }
    ]
  })
}''')
    else:
        iam_blocks.append('''resource "aws_iam_policy" "deploy_policy" {
  name        = "deploy-policy"
  description = "CI/CD deployment policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject"]
        Resource = "arn:aws:s3:::deploy-bucket/*"
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:UpdateFunctionCode"]
        Resource = "arn:aws:lambda:us-east-1:*:function:app-*"
      }
    ]
  })
}''')

    if "overly_permissive_role" in active:
        iam_blocks.append('''
resource "aws_iam_role" "app_role" {
  name = "app-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "app_admin" {
  role       = aws_iam_role.app_role.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}''')
    else:
        iam_blocks.append('''
resource "aws_iam_role" "app_role" {
  name = "app-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "app_s3_read" {
  role       = aws_iam_role.app_role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
}''')

    if "cross_account_trust" in active:
        iam_blocks.append('''
resource "aws_iam_role" "cross_account_role" {
  name = "cross-account-access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}''')
    else:
        iam_blocks.append('''
resource "aws_iam_role" "cross_account_role" {
  name = "cross-account-access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "sts:ExternalId" = "unique-external-id-abc123"
          }
        }
      }
    ]
  })
}''')

    iam_tf = "\n".join(iam_blocks) + "\n"

    # --- deployment.yaml (for k8s_secret_in_plaintext) ---
    if "k8s_secret_in_plaintext" in active:
        deploy_yaml = '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-server
  namespace: production
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api-server
  template:
    metadata:
      labels:
        app: api-server
    spec:
      containers:
      - name: api-server
        image: company/api:v3.2.1
        env:
        - name: DB_PASSWORD
          value: "prod-password-12345"
        - name: API_SECRET_KEY
          value: "sk-live-abcdef123456"
        ports:
        - containerPort: 8080
'''
    else:
        deploy_yaml = '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-server
  namespace: production
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api-server
  template:
    metadata:
      labels:
        app: api-server
    spec:
      containers:
      - name: api-server
        image: company/api:v3.2.1
        env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef:
              name: db-credentials
              key: password
        - name: API_SECRET_KEY
          valueFrom:
            secretKeyRef:
              name: api-secrets
              key: secret-key
        ports:
        - containerPort: 8080
'''

    return {
        "main.tf": main_tf,
        "variables.tf": variables_tf,
        "iam.tf": iam_tf,
        "deployment.yaml": deploy_yaml,
    }
