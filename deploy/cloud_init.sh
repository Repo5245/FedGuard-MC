#!/bin/bash
# Boot script for every cloud node: a deliberately vulnerable web app (victim) + a test SSH user
# (brute-force target) + Python env for the FedGuard client.
# The node is reachable ONLY from your own IP and your attacker VM (see the firewall rules in terraform).
set -e
apt-get update -y
apt-get install -y docker.io python3-venv git
systemctl enable --now docker
docker run -d --restart unless-stopped -p 80:80 vulnerables/web-dvwa          # victim web app (WebExploit target)
useradd -m -s /bin/bash labuser || true
echo "labuser:$(openssl rand -hex 4)" | chpasswd        # random weak-ish password: brute force will mostly FAIL (traffic is what matters)
sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null || true
systemctl restart ssh || systemctl restart sshd || true
