variable "audit_metadata" {
  type = object({
    command = string
    kind    = string
  })
}

resource "aws_instance" "nested" {
  ami           = "ami-00000000000000001"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  # audit: clean explicitly-reviewed-module-excluded-from-scope
  provisioner "local-exec" {
    command = "echo fixture-marker"
  }
}

output "audit_metadata" {
  value = var.audit_metadata
}
