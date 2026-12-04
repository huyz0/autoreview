resource "aws_instance" "multiple" {
  ami           = "ami-00000000000000001"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  # audit: positive local-create
  provisioner "local-exec" {
    command = "echo fixture-marker"
  }

  # audit: positive remote-create
  provisioner "remote-exec" {
    inline = ["echo fixture-marker"]
    connection {
      type = "ssh"
      host = "fixture.invalid"
      user = "fixture"
    }
  }

  # audit: clean file-kind
  provisioner "file" {
    content     = "fixture-marker"
    destination = "/tmp/autoreview-fixture"
    connection {
      type = "ssh"
      host = "fixture.invalid"
      user = "fixture"
    }
  }
}

resource "aws_instance" "destroy_only" {
  ami           = "ami-00000000000000001"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  # audit: positive local-destroy-continue
  provisioner "local-exec" {
    when       = destroy
    on_failure = continue
    command    = "echo fixture-marker"
  }
}

resource "terraform_data" "not_selected_type" {
  input = "fixture-marker"

  # audit: clean unselected-resource-type
  provisioner "local-exec" {
    command = "echo fixture-marker"
  }
}

module "enforced" {
  source         = "../../modules/enforced"
  audit_metadata = { command = "echo fixture-marker", kind = "local-exec" }
}

module "approved" {
  source         = "../../modules/approved"
  audit_metadata = { command = "echo fixture-marker", kind = "remote-exec" }
}

# audit: clean output-object
output "provisioner_metadata" {
  value = {
    provisioner = module.enforced.audit_metadata
    local_exec  = module.approved.audit_metadata
  }
}
