variable "existing_bucket_name" {
  type = string
}

variable "allowed_origins" {
  type = set(string)
}

resource "aws_s3_bucket_cors_configuration" "writer_selected_owner_excluded" {
  bucket = aws_s3_bucket.writer_selected_owner_excluded.id

  cors_rule {
    id              = "restricted-first"
    allowed_methods = ["GET"]
    allowed_origins = ["https://client.example.invalid"]
  }

  cors_rule {
    id              = "mixed-list"
    allowed_methods = ["PUT"]
    # audit: hit first-wildcard-in-multi-rule-declaration
    allowed_origins = ["https://client.example.invalid", "*"]
  }

  cors_rule {
    id              = "later-wildcard"
    allowed_methods = ["HEAD"]
    # audit: clean subsequent-wildcard-in-same-resource
    allowed_origins = ["*"]
  }
}

resource "aws_s3_bucket_cors_configuration" "computed_bucket_literal_wildcard" {
  bucket = var.existing_bucket_name

  cors_rule {
    allowed_methods = ["GET", "HEAD"]
    # audit: hit selected-writer-external-or-computed-bucket
    allowed_origins = ["*"]
  }
}

resource "aws_s3_bucket_cors_configuration" "computed_origins" {
  bucket = "audit-fixture-computed-origins"

  cors_rule {
    allowed_methods = ["POST"]
    # audit: clean computed-origin-list
    allowed_origins = var.allowed_origins
  }
}

resource "aws_s3_bucket_cors_configuration" "restricted" {
  bucket = "audit-fixture-restricted-writer"

  cors_rule {
    allowed_headers = ["*"]
    allowed_methods = ["PUT", "POST"]
    # audit: clean wildcard-headers-restricted-origin
    allowed_origins = ["https://uploads.example.invalid"]
  }
}
