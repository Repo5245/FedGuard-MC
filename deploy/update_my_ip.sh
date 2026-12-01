#!/bin/bash
# Re-allow your current public IP in the firewall of every cloud site (AWS, Azure, GCP).
# Run this when ssh / the DVWA page times out because your IP changed (mobile data, hotspot, new Wi-Fi).
# It plans each cloud, refuses if anything other than the firewall would change, shows the plan, and asks before applying.
#   bash deploy/update_my_ip.sh
# Optional: AZ_VM_SIZE (default Standard_B2als_v2), ATTACKER_IP (keeps the attacker VM allowed).
set -euo pipefail
cd "$(dirname "$0")/terraform"

MYIP=$(curl -4 -s --max-time 10 https://ifconfig.me)
[[ "$MYIP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Could not find your IPv4 address"; exit 1; }
PUB=$(cat ~/.ssh/id_ed25519.pub)
AZ_VM_SIZE=${AZ_VM_SIZE:-Standard_B2als_v2}
ATTACKER_IP=${ATTACKER_IP:-$( [ -d attacker/.terraform ] && (cd attacker && terraform output -raw public_ip 2>/dev/null) || true)}
# `aws login` credentials are not read by the Terraform AWS provider directly; export them for this run only.
eval "$(aws configure export-credentials --format env 2>/dev/null)" || true

vars_for() {
  case $1 in
    aws)   echo "-var=my_ip=$MYIP/32" ;;
    azure) echo "-var=subscription_id=$(az account show --query id -o tsv) -var=my_ip=$MYIP -var=vm_size=$AZ_VM_SIZE" ;;
    gcp)   echo "-var=project=$(gcloud config get-value project 2>/dev/null) -var=my_ip=$MYIP/32" ;;
    attacker) echo "-var=my_ip=$MYIP/32" ;;
  esac
  [ "$1" = attacker ] || echo "-var=attacker_ip=$ATTACKER_IP"
}
FIREWALL='aws_security_group\.sg|azurerm_network_security_group\.nsg|google_compute_firewall\.allow'

echo "Your current IP: $MYIP"
todo=()
for c in aws azure gcp attacker; do
  { [ -d "$c/.terraform" ] && [ -n "$(cd "$c" && terraform state list 2>/dev/null)" ]; } || { echo "$c: not deployed, skipped"; continue; }
  # shellcheck disable=SC2046
  out=$(cd "$c" && terraform plan -input=false -no-color -out="$c.tfplan" $(vars_for $c) \
          -var="ssh_pubkey=$PUB" 2>&1) || { echo "$c: plan failed"; echo "$out" | grep -A3 Error; exit 1; }
  if echo "$out" | grep -q "No changes"; then echo "$c: already allows $MYIP"; continue; fi
  other=$(echo "$out" | grep -E '^  # .* will be' | grep -vE "$FIREWALL" || true)
  if [ -n "$other" ]; then echo "$c: plan changes more than the firewall - NOT applying:"; echo "$other"; exit 1; fi
  echo "$c: $(echo "$out" | grep -E '^Plan:')  (firewall only)"
  todo+=("$c")
done
[ ${#todo[@]} -eq 0 ] && { echo "Nothing to update."; exit 0; }

read -r -p "Apply the firewall update for: ${todo[*]} ? [y/N] " ok
[ "$ok" = y ] || [ "$ok" = Y ] || { echo "Not applied."; exit 0; }
for c in "${todo[@]}"; do (cd "$c" && terraform apply -input=false -no-color "$c.tfplan" | grep -E "Apply complete|Error"); done
