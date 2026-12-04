resource "aws_instance" "kind_filter" {
  ami           = "ami-00000000000000001"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  # audit: positive selected-local-kind
  provisioner "local-exec" {
    command = "echo fixture-marker"
  }

  # audit: clean unselected-remote-kind
  provisioner "remote-exec" {
    inline = ["echo fixture-marker"]
    connection {
      type = "ssh"
      host = "fixture.invalid"
      user = "fixture"
    }
  }
}
