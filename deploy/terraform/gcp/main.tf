# GCP site: VPC + subnet with VPC Flow Logs (to Cloud Logging) + VM (victim + FedGuard client).
# Usage: gcloud auth application-default login && terraform init && terraform apply -var="project=YOUR_PROJECT" -var="my_ip=$(curl -s ifconfig.me)/32" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
terraform {
  required_providers { google = { source = "hashicorp/google", version = "~> 6.0" } }
}
provider "google" {
  project = var.project
  region  = var.region
}

variable "project"    {}
variable "region"     { default = "asia-south1" }
variable "my_ip"      {}
variable "ssh_pubkey" {}
variable "attacker_ip" { default = "" }

resource "google_compute_network" "v" {
  name = "fedguard-vpc"
  auto_create_subnetworks = false
}
resource "google_compute_subnetwork" "s" {
  name = "fedguard-subnet"
  ip_cidr_range = "10.2.0.0/24"
  network = google_compute_network.v.id
  region = var.region
  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling = 1.0
    metadata = "INCLUDE_ALL_METADATA"
  }
}
resource "google_compute_firewall" "allow" {
  name = "fedguard-allow-me"
  network = google_compute_network.v.name
  allow { protocol = "tcp" }
  source_ranges = compact([var.my_ip, var.attacker_ip == "" ? "" : "${var.attacker_ip}/32"])
}
resource "google_compute_instance" "vm" {
  name = "fedguard-gcp-node"
  machine_type = "e2-small"
  zone = "${var.region}-a"
  boot_disk {
    initialize_params { image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64" }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.s.id
    access_config {}
  }
  metadata = { ssh-keys = "ubuntu:${var.ssh_pubkey}" }
  metadata_startup_script = file("${path.module}/../../cloud_init.sh")
}
output "public_ip"  { value = google_compute_instance.vm.network_interface[0].access_config[0].nat_ip }
output "private_ip" { value = google_compute_instance.vm.network_interface[0].network_ip }
