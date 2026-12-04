resource "aws_iam_role" "example" {
  name = "fixture-identity-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "attached_literal" {
  name = "fixture-inline-literal"
  role = aws_iam_role.example.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "Ec2:getpasswordDATA"
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "linked_document" {
  statement {
    effect = "Allow"
    actions = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "attached_via_document" {
  name = "fixture-inline-from-document"
  role = aws_iam_role.example.name
  policy = data.aws_iam_policy_document.linked_document.json
}

resource "aws_iam_policy" "standalone_managed" {
  name = "fixture-unattached-managed"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = ["*"] },
      { Effect = "Deny", Action = ["secretsmanager:GetSecretValue"], Resource = ["*"] }
    ]
  })
}

data "aws_iam_policy_document" "standalone_draft" {
  statement {
    effect = "Allow"
    actions = ["ec2:GetPasswordData"]
    resources = ["*"]
  }
}
