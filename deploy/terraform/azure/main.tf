# Azure site: VNet + VM (victim + FedGuard client) + VNet flow logs -> Storage account.
# Usage: az login && terraform init && terraform apply -var="my_ip=$(curl -s ifconfig.me)" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
terraform {
  required_providers { azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" } }
}
provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

variable "subscription_id" {}
variable "location"   { default = "centralindia" }
variable "my_ip"      {}
variable "ssh_pubkey" {}
variable "attacker_ip" { default = "" }
variable "vm_size"    { default = "Standard_B2s" }   # change if Azure reports SkuNotAvailable

resource "azurerm_resource_group" "rg" {
  name = "fedguard-rg"
  location = var.location
}
resource "azurerm_virtual_network" "v" {
  name = "fedguard-vnet"
  address_space = ["10.1.0.0/16"]
  location = var.location
  resource_group_name = azurerm_resource_group.rg.name
}
resource "azurerm_subnet" "s" {
  name = "default"
  resource_group_name = azurerm_resource_group.rg.name
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes = ["10.1.0.0/24"]
}
resource "azurerm_network_security_group" "nsg" {
  name = "fedguard-nsg"
  location = var.location
  resource_group_name = azurerm_resource_group.rg.name
  security_rule {
    name = "allow-me"
    priority = 100
    direction = "Inbound"
    access = "Allow"
    protocol = "Tcp"
    source_port_range = "*"
    destination_port_range = "*"
    source_address_prefixes = compact([var.my_ip, var.attacker_ip])
    destination_address_prefix = "*"
  }
}
resource "azurerm_public_ip" "ip" {
  name = "fedguard-ip"
  location = var.location
  resource_group_name = azurerm_resource_group.rg.name
  allocation_method = "Static"
  sku = "Standard"
}
resource "azurerm_network_interface" "nic" {
  name = "fedguard-nic"
  location = var.location
  resource_group_name = azurerm_resource_group.rg.name
  ip_configuration {
    name = "ipc"
    subnet_id = azurerm_subnet.s.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id = azurerm_public_ip.ip.id
  }
}
resource "azurerm_network_interface_security_group_association" "a" {
  network_interface_id = azurerm_network_interface.nic.id
  network_security_group_id = azurerm_network_security_group.nsg.id
}
resource "azurerm_linux_virtual_machine" "vm" {
  name = "fedguard-azure-node"
  location = var.location
  resource_group_name = azurerm_resource_group.rg.name
  size = var.vm_size
  admin_username = "azureuser"
  network_interface_ids = [azurerm_network_interface.nic.id]
  custom_data = base64encode(file("${path.module}/../../cloud_init.sh"))
  admin_ssh_key {
    username = "azureuser"
    public_key = var.ssh_pubkey
  }
  os_disk {
    caching = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }
  source_image_reference {
    publisher = "Canonical"
    offer = "ubuntu-24_04-lts"
    sku = "server"
    version = "latest"
  }
}
resource "random_string" "sa" {
  length = 8
  special = false
  upper = false
}
resource "azurerm_storage_account" "logs" {
  name = "fgflow${random_string.sa.result}"
  resource_group_name = azurerm_resource_group.rg.name
  location = var.location
  account_tier = "Standard"
  account_replication_type = "LRS"
}
resource "azurerm_network_watcher" "nw" {
  name = "fedguard-nw"
  location = var.location
  resource_group_name = azurerm_resource_group.rg.name
}
resource "azurerm_network_watcher_flow_log" "f" {
  name = "fedguard-vnet-flowlog"
  network_watcher_name = azurerm_network_watcher.nw.name
  resource_group_name = azurerm_resource_group.rg.name
  target_resource_id = azurerm_virtual_network.v.id
  storage_account_id = azurerm_storage_account.logs.id
  enabled = true
  version = 2
  retention_policy {
    enabled = true
    days = 7
  }
}
output "public_ip"       { value = azurerm_public_ip.ip.ip_address }
output "private_ip"      { value = azurerm_network_interface.nic.private_ip_address }
output "storage_account" { value = azurerm_storage_account.logs.name }
