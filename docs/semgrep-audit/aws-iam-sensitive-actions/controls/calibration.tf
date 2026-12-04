data "aws_iam_policy_document" "unrestricted_calibration" {
  statement {
    effect = "Allow"
    actions = ["*"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "wildcard_calibration" {
  statement {
    effect = "Allow"
    actions = ["*"]
    resources = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:fixture-example-AbCdEf"]
  }
}

data "aws_iam_policy_document" "passrole_calibration" {
  statement {
    effect = "Allow"
    actions = ["iam:PassRole"]
    resources = ["*"]
  }
}
