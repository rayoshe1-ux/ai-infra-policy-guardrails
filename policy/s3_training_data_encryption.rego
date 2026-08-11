package main

import rego.v1

# Deny S3 buckets tagged as AI/ML training data that lack a
# server-side encryption configuration.
#
# Threat: unencrypted storage for training data increases the
# blast radius of a misconfigured bucket policy or leaked
# credential — training sets often contain sensitive or
# proprietary data, and encryption at rest is a baseline control.

deny contains msg if {
	some name, instances in input.resource.aws_s3_bucket
	some bucket in instances
	is_training_data_bucket(bucket)
	not has_encryption_config(name)
	msg := sprintf(
		"S3 bucket '%v' tagged 'ai-training-data' must have server-side encryption configured",
		[name],
	)
}

is_training_data_bucket(bucket) if {
	bucket.tags.Purpose == "ai-training-data"
}

has_encryption_config(bucket_name) if {
	some enc_name, enc_instances in input.resource.aws_s3_bucket_server_side_encryption_configuration
	some enc in enc_instances
	enc.bucket == sprintf("${aws_s3_bucket.%v.id}", [bucket_name])
}
