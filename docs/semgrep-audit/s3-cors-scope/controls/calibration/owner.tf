resource "aws_s3_bucket" "policy_calibration" {
  bucket              = "audit-fixture-object-lock-calibration"
  object_lock_enabled = false
}
