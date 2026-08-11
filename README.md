# AI Infra Policy Guardrails

Policy-as-code guardrails, built with [OPA](https://www.openpolicyagent.org/)/Rego
and [Conftest](https://www.conftest.dev/), that block common AI infrastructure
misconfigurations before they reach production.

## Policies

| Rule | Threat | Enforces | File |
|---|---|---|---|
| `s3_training_data_encryption` | Unencrypted training data increases blast radius if a bucket policy or credential leaks | Any `aws_s3_bucket` tagged `Purpose: ai-training-data` must have a matching `aws_s3_bucket_server_side_encryption_configuration` | `policy/s3_training_data_encryption.rego` |
| `iam_ai_agent_least_privilege` | AI agents act autonomously at machine speed — a wildcard grant on an agent's role means a prompt injection or compromised agent can take any action on any resource | Any `aws_iam_role_policy` attached to a role tagged `Purpose: ai-agent` must not contain a wildcard (`"*"`) action or resource | `policy/iam_ai_agent_least_privilege.rego` |

## Repo layout

```
policy/
  s3_training_data_encryption.rego              # policy 1: training data encryption
  s3_training_data_encryption_test.rego         # unit tests
  iam_ai_agent_least_privilege.rego             # policy 2: AI agent IAM least privilege
  iam_ai_agent_least_privilege_test.rego        # unit tests
examples/
  insecure.tf / secure.tf                       # S3 encryption fixtures
  iam_insecure.tf / iam_secure.tf               # IAM least-privilege fixtures
.github/workflows/
  policy-checks.yml                             # CI: runs Conftest + OPA tests on every PR
```

## Run it yourself

```bash
# Unit test the policy logic directly
opa test policy/ -v

# Check real Terraform files against the policies
conftest test examples/insecure.tf -p policy/       # → FAIL (no encryption)
conftest test examples/secure.tf -p policy/          # → PASS
conftest test examples/iam_insecure.tf -p policy/    # → FAIL (wildcard grant)
conftest test examples/iam_secure.tf -p policy/      # → PASS
```

## A note on `jsonencode()` and static analysis

The IAM policy document in Terraform is typically wrapped in `jsonencode()`.
Conftest's static HCL parser does not evaluate Terraform functions, so the
`policy` field arrives as an unevaluated expression string rather than
structured JSON. `iam_ai_agent_least_privilege.rego` handles this with a
regex match against the raw text — the same technique tools like tfsec and
Checkov use for `jsonencode()`-wrapped fields. It's a known limitation of
static IaC analysis worth knowing, not a bug in this policy.

## CI

`.github/workflows/policy-checks.yml` runs on every PR touching `.tf` or
`policy/` files: it confirms each insecure fixture is blocked, each secure
fixture passes, and all OPA unit tests pass — so a broken policy or a
regression is caught automatically.

## Why this pattern

Two rules on purpose, to show the pattern is repeatable: policy + matching
passing/failing fixtures + unit tests + a CI gate. The same structure scales
to further AI infrastructure risks — inference endpoints deployed without
logging, hardcoded LLM API keys instead of a secrets manager, missing
network isolation between training and inference resources.
