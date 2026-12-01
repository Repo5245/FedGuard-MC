# AWS site: VPC + subnet + VM (victim + FedGuard client) + VPC Flow Logs -> S3.
# Usage: terraform init && terraform apply -var="my_ip=$(curl -s ifconfig.me)/32" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }
}
provider "aws" { region = var.region }

variable "region"     { default = "ap-south-1" }
variable "my_ip"      { description = "your public IP /32 (SSH + attacker VM allowed)" }
variable "ssh_pubkey" {}
variable "attacker_ip" { default = "" }

resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
  enable_dns_hostnames = true
  tags = { Name = "fedguard-aws" }
}
resource "aws_subnet" "s" {
  vpc_id = aws_vpc.v.id
  cidr_block = "10.0.1.0/24"
  map_public_ip_on_launch = true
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
  ingress {   # SSH, web app and FL only from your IP / attacker VM
    from_port = 0
    to_port   = 65535
    protocol  = "tcp"
    cidr_blocks = compact([var.my_ip, var.attacker_ip == "" ? "" : "${var.attacker_ip}/32"])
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
  key_name   = "fedguard"
  public_key = var.ssh_pubkey
}
resource "aws_instance" "vm" {
  ami = data.aws_ami.ubuntu.id
  instance_type = "t3.small"
  subnet_id = aws_subnet.s.id
  vpc_security_group_ids = [aws_security_group.sg.id]
  key_name = aws_key_pair.k.key_name
  user_data = file("${path.module}/../../cloud_init.sh")
  tags = { Name = "fedguard-aws-node" }
}
resource "random_id" "b" { byte_length = 4 }
resource "aws_s3_bucket" "logs" {
  bucket = "fedguard-flowlogs-${random_id.b.hex}"
  force_destroy = true
}
resource "aws_flow_log" "f" {
  vpc_id = aws_vpc.v.id
  traffic_type = "ALL"
  log_destination_type = "s3"
  log_destination = aws_s3_bucket.logs.arn
  max_aggregation_interval = 60
  destination_options {
    file_format = "plain-text"
    per_hour_partition = true
  }
}
output "public_ip"  { value = aws_instance.vm.public_ip }
output "private_ip" { value = aws_instance.vm.private_ip }
output "log_bucket" { value = aws_s3_bucket.logs.bucket }
