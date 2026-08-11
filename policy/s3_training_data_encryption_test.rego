package main_test

import rego.v1
import data.main

test_deny_when_no_encryption_config if {
	fixture := {"resource": {"aws_s3_bucket": {"training_data": [{
		"bucket": "ml-training-data-prod",
		"tags": {"Purpose": "ai-training-data"},
	}]}}}
	count(main.deny) == 1 with input as fixture
}

test_allow_when_encryption_config_present if {
	fixture := {"resource": {
		"aws_s3_bucket": {"training_data": [{
			"bucket": "ml-training-data-prod",
			"tags": {"Purpose": "ai-training-data"},
		}]},
		"aws_s3_bucket_server_side_encryption_configuration": {"training_data": [{
			"bucket": "${aws_s3_bucket.training_data.id}",
		}]},
	}}
	count(main.deny) == 0 with input as fixture
}

test_allow_when_bucket_not_training_data if {
	fixture := {"resource": {"aws_s3_bucket": {"other_bucket": [{
		"bucket": "some-other-bucket",
		"tags": {"Purpose": "app-logs"},
	}]}}}
	count(main.deny) == 0 with input as fixture
}
