# Attacker VM: a small AWS VM in its OWN network, used only to run deploy/attacks/run_attacks.sh against
# the three victim VMs you created yourselves. Separate folder so it can be destroyed on its own.
# Usage: terraform init && terraform apply -var="my_ip=$(curl -4 -s ifconfig.me)/32" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
# Then re-apply each victim site with -var="attacker_ip=$(terraform output -raw public_ip)".
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }
}
provider "aws" { region = var.region }

variable "region"     { default = "ap-south-1" }
variable "my_ip"      { description = "your public IP /32 (only SSH from here is allowed)" }
variable "ssh_pubkey" {}

resource "aws_vpc" "v" {
  cidr_block = "10.99.0.0/16"
  tags = { Name = "fedguard-attacker" }
}
resource "aws_subnet" "s" {
  vpc_id = aws_vpc.v.id
  cidr_block = "10.99.1.0/24"
}
resource "aws_internet_gateway" "g" { vpc_id = aws_vpc.v.id }
resource "aws_route_table" "r" {
  vpc_id = aws_vpc.v.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.g.id
  }
}
resource "aws_route_table_association" "a" {
  subnet_id = aws_subnet.s.id
  route_table_id = aws_route_table.r.id
}
resource "aws_security_group" "sg" {
  vpc_id = aws_vpc.v.id
  ingress {   # SSH only, only from your IP
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = [var.my_ip]
  }
  egress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
data "aws_ami" "ubuntu" {
  most_recent = true
  owners = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}
resource "aws_key_pair" "k" {
  key_name   = "fedguard-attacker"
  public_key = var.ssh_pubkey
}
resource "aws_instance" "vm" {
  ami = data.aws_ami.ubuntu.id
  instance_type = "t3.micro"
  subnet_id = aws_subnet.s.id
  vpc_security_group_ids = [aws_security_group.sg.id]
  key_name = aws_key_pair.k.key_name
  user_data = <<-EOF
    #!/bin/bash
    apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y nmap hydra sqlmap nikto curl
  EOF
  tags = { Name = "fedguard-attacker" }
}
# Fixed public IP, so the victim firewalls stay correct even if this VM is stopped and started again.
resource "aws_eip" "ip" {
  instance = aws_instance.vm.id
  domain   = "vpc"
}
output "public_ip" { value = aws_eip.ip.public_ip }
