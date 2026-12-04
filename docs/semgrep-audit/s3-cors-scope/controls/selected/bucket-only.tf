resource "aws_s3_bucket_cors_configuration" "writer_type_excluded" {
  bucket = "audit-fixture-writer-type-excluded"

  cors_rule {
    allowed_methods = ["GET", "HEAD"]
    # audit: clean configured-path-but-excluded-type
    allowed_origins = ["*"]
  }
}
