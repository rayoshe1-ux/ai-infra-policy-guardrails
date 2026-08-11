# Example: PASSES policy — IAM policy for an AI agent role scoped to
# specific actions and resources.
resource "aws_iam_role" "ai_agent" {
  name = "ai-agent-execution-role"

  tags = {
    Purpose = "ai-agent"
  }

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "ai_agent_policy" {
  name = "ai-agent-policy"
  role = aws_iam_role.ai_agent.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "s3:GetObject"]
      Resource = "arn:aws:s3:::ai-agent-scoped-bucket/*"
    }]
  })
}
