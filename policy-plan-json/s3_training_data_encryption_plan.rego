package main

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	is_training_data_bucket(rc.change.after)
	not has_encryption_config(rc.name)
	msg := sprintf(
		"S3 bucket '%v' tagged 'ai-training-data' must have server-side encryption configured",
		[rc.name],
	)
}

is_training_data_bucket(after) if {
	after.tags.Purpose == "ai-training-data"
}

has_encryption_config(bucket_name) if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	rc.change.after.bucket == sprintf("${aws_s3_bucket.%v.id}", [bucket_name])
}
