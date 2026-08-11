package main

import rego.v1

# Deny IAM role policies attached to roles tagged as AI agents that grant
# wildcard actions or wildcard resources.
#
# Threat: AI agents increasingly act autonomously and at machine speed.
# A wildcard ("*") action or resource on an agent's execution role means
# a prompt-injection, a bug, or a compromised agent can take any action
# on any resource — turning a narrow automation into a fully privileged
# actor. Least privilege is the baseline control for any non-human
# identity, and agent identities need it more than most.
#
# Note: Terraform's jsonencode() is not evaluated by static HCL parsing,
# so the policy document arrives as an unevaluated expression string.
# This rule regex-matches the raw text for wildcard grants — a known
# limitation of static IaC analysis, same approach tools like tfsec and
# Checkov use for jsonencode()-wrapped policy documents.

deny contains msg if {
	some role_name, role_instances in input.resource.aws_iam_role
	some role in role_instances
	is_ai_agent_role(role)

	some policy_name, policy_instances in input.resource.aws_iam_role_policy
	some pol in policy_instances
	references_role(pol.role, role_name)

	has_wildcard_grant(pol.policy)

	msg := sprintf(
		"IAM policy '%v' attached to AI agent role '%v' grants a wildcard action or resource — scope to specific actions/resources",
		[policy_name, role_name],
	)
}

is_ai_agent_role(role) if {
	role.tags.Purpose == "ai-agent"
}

references_role(role_ref, role_name) if {
	role_ref == sprintf("${aws_iam_role.%v.id}", [role_name])
}

has_wildcard_grant(policy_str) if {
	regex.match(`Action\s*=\s*"\*"`, policy_str)
}

has_wildcard_grant(policy_str) if {
	regex.match(`Resource\s*=\s*"\*"`, policy_str)
}
