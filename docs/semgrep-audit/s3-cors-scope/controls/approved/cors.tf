resource "aws_s3_bucket_cors_configuration" "approved_writer" {
  bucket = aws_s3_bucket.approved_writer.id

  cors_rule {
    allowed_methods = ["GET", "HEAD"]
    # audit: clean excluded-writer-with-selected-owner
    allowed_origins = ["*"]
  }
}
