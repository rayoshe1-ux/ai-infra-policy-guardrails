# Example: PASSES policy — training data bucket with encryption enabled
resource "aws_s3_bucket" "training_data" {
  bucket = "ml-training-data-prod"

  tags = {
    Purpose = "ai-training-data"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "training_data" {
  bucket = aws_s3_bucket.training_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
