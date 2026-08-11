# Example: FAILS policy — training data bucket with no encryption configured
resource "aws_s3_bucket" "training_data" {
  bucket = "ml-training-data-prod"

  tags = {
    Purpose = "ai-training-data"
  }
}
