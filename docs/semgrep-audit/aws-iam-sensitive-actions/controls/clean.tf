variable "computed_resource" {
  type = string
}
variable "computed_action" {
  type = string
}
variable "external_document" {
  type = string
}
variable "external_role_name" {
  type = string
}

resource "aws_iam_policy" "restricted_and_unknown" {
  name = "fixture-boundaries"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ec2:GetPasswordData", Resource = "arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef0" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fixture-example-AbCdEf" },
      { Effect = "Allow", Action = "ec2:GetPasswordData", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "us-east-1" } } },
      { Effect = "Deny", Action = "secretsmanager:GetSecretValue", Resource = "*" },
      { Effect = "Allow", Action = "secretsmanager:DescribeSecret", Resource = "*" },
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      { Effect = "Allow", Action = "ssm:*", Resource = "*" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = var.computed_resource },
      { Effect = "Allow", Action = var.computed_action, Resource = "*" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", NotResource = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fixture-example-AbCdEf" },
      { Effect = "Allow", NotAction = "ec2:GetPasswordData", Resource = "*" }
    ]
  })
}

data "aws_iam_policy_document" "overridden" {
  override_policy_documents = [var.external_document]
  statement {
    sid = "MayBeReplaced"
    effect = "Allow"
    actions = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "external_document" {
  name = "fixture-external"
  role = var.external_role_name
  policy = var.external_document
}

resource "aws_iam_role_policy" "computed_attachment" {
  name = "fixture-computed-attachment"
  role = var.external_role_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "ec2:GetPasswordData", Resource = "*" }]
  })
}

resource "aws_secretsmanager_secret_policy" "resource_local" {
  secret_arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fixture-example-AbCdEf"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { AWS = "arn:aws:iam::111122223333:role/fixture-reader" }
      Action = "secretsmanager:GetSecretValue"
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "resource_principal" {
  statement {
    effect = "Allow"
    actions = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
    principals {
      type = "AWS"
      identifiers = ["arn:aws:iam::111122223333:role/fixture-reader"]
    }
  }
}
