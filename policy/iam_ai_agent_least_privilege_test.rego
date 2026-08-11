package main_test

import rego.v1
import data.main

test_deny_when_wildcard_action if {
	fixture := {"resource": {
		"aws_iam_role": {"ai_agent": [{
			"name": "ai-agent-execution-role",
			"tags": {"Purpose": "ai-agent"},
		}]},
		"aws_iam_role_policy": {"ai_agent_policy": [{
			"name": "ai-agent-policy",
			"role": "${aws_iam_role.ai_agent.id}",
			"policy": "Action = \"*\" Resource = \"arn:aws:s3:::some-bucket/*\"",
		}]},
	}}
	count(main.deny) == 1 with input as fixture
}

test_deny_when_wildcard_resource if {
	fixture := {"resource": {
		"aws_iam_role": {"ai_agent": [{
			"name": "ai-agent-execution-role",
			"tags": {"Purpose": "ai-agent"},
		}]},
		"aws_iam_role_policy": {"ai_agent_policy": [{
			"name": "ai-agent-policy",
			"role": "${aws_iam_role.ai_agent.id}",
			"policy": "Action = \"bedrock:InvokeModel\" Resource = \"*\"",
		}]},
	}}
	count(main.deny) == 1 with input as fixture
}

test_allow_when_scoped if {
	fixture := {"resource": {
		"aws_iam_role": {"ai_agent": [{
			"name": "ai-agent-execution-role",
			"tags": {"Purpose": "ai-agent"},
		}]},
		"aws_iam_role_policy": {"ai_agent_policy": [{
			"name": "ai-agent-policy",
			"role": "${aws_iam_role.ai_agent.id}",
			"policy": "Action = \"bedrock:InvokeModel\" Resource = \"arn:aws:s3:::ai-agent-scoped-bucket/*\"",
		}]},
	}}
	count(main.deny) == 0 with input as fixture
}

test_allow_when_role_not_ai_agent if {
	fixture := {"resource": {
		"aws_iam_role": {"other_role": [{
			"name": "some-other-role",
			"tags": {"Purpose": "app-backend"},
		}]},
		"aws_iam_role_policy": {"other_policy": [{
			"name": "other-policy",
			"role": "${aws_iam_role.other_role.id}",
			"policy": "Action = \"*\" Resource = \"*\"",
		}]},
	}}
	count(main.deny) == 0 with input as fixture
}
