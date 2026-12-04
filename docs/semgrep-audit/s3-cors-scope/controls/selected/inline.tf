resource "aws_s3_bucket" "legacy_wildcard" {
  bucket = "audit-fixture-legacy-wildcard"

  cors_rule {
    allowed_headers = ["*"]
    allowed_methods = ["GET"]
    # audit: hit legacy-wildcard
    allowed_origins = ["*"]
  }
}

resource "aws_s3_bucket" "legacy_restricted" {
  bucket = "audit-fixture-legacy-restricted"

  cors_rule {
    allowed_headers = ["*"]
    allowed_methods = ["PUT"]
    # audit: clean wildcard-headers-and-domain-suffix
    allowed_origins = ["https://*.example.invalid", "https://client.example.invalid"]
    expose_headers  = ["ETag"]
  }
}

resource "aws_s3_bucket" "legacy_metadata" {
  bucket = "audit-fixture-legacy-metadata"

  tags = {
    allowed_origins = "*"
  }
}
