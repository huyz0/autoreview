resource "aws_db_instance" "policy_calibration" {
  allocated_storage          = 20
  engine                     = "postgres"
  instance_class             = "db.t3.micro"
  username                   = "fixture"
  manage_master_user_password = true
  skip_final_snapshot        = true
  multi_az                   = false
}
