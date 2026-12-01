# Real multi-cloud deployment

You need your own AWS, Azure and GCP accounts (student credits / free tiers). **Create accounts, keys and
logins yourselves; never commit keys.** Expected cost for 1–2 days with the small VMs below: a few USD –
run `terraform destroy` in each folder when done.

## 0. Rehearse on a laptop (no cloud)
The whole live system (training, detectors, simulated traffic, dashboard) with one command:
```bash
bash deploy/run_local_live.sh
```

## 1. Create the three sites
```bash
cd deploy/terraform/aws   && terraform init && terraform apply -var="my_ip=$(curl -4 -s ifconfig.me)/32" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
cd ../azure               && terraform init && terraform apply -var="subscription_id=..." -var="my_ip=$(curl -4 -s ifconfig.me)" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
cd ../gcp                 && terraform init && terraform apply -var="project=..." -var="my_ip=$(curl -4 -s ifconfig.me)/32" -var="ssh_pubkey=$(cat ~/.ssh/id_ed25519.pub)"
```
If Azure reports `SkuNotAvailable`, add `-var="vm_size=Standard_B2als_v2"` (or another 2-vCPU size). If your public IP changes (ssh times out), run `bash deploy/update_my_ip.sh`: it updates only the firewalls, after asking. SSH users: `azureuser` (Azure), `ubuntu` (GCP, AWS).

Also create one small **attacker VM** (any cloud) and re-apply each site with `-var="attacker_ip=<its IP>"`.
For CATA to judge clients *inside* a cloud you need ≥ 2 clients per cloud: run the client twice per cloud on
different log slices (e.g. two subnets or two time ranges), or add a second VM per site.

## 2. Generate labelled traffic
Normal traffic: browse the DVWA app, `apt update`, `curl` between nodes, etc. Attacks (own VMs only, no DoS):
```bash
VICTIMS="AWS_PUB:AWS_PRIV AZ_PUB:AZ_PRIV GCP_PUB:GCP_PRIV" bash deploy/attacks/run_attacks.sh   # writes attack_schedule.csv
```

## 3. Collect flow logs (wait ~15 min for delivery)
Bucket / account names come from `terraform output` in each folder.
```bash
AWS_BUCKET=... AZ_ACCOUNT=... GCP_PROJECT=... bash deploy/collect_logs.sh
```

## 4. Federate (train)
The testbed VMs have no permission to read their own flow-log storage, so each cloud's *site* (log sync, federated
client, detector) runs on the operator laptop as its own process, logged in to that cloud only, with its own folder.
In production each site would run inside its cloud with a read-only role; the code is the same.

Coordinator (the laptop here, or a VM with port 8080 open to the clients only; TLS certs in `deploy/certs/`):
```bash
python deploy/server.py --rounds 25 --min-clients 6 --log-dir federation --certs deploy/certs
```
Two clients per cloud (CATA judges each client against its own cloud's peers), on alternating time windows:
```bash
for k in 0 1; do
  save=(); [ $k = 0 ] && save=(--save-detector models/aws_detector.pt)
  python deploy/client.py --provider aws --logs "data/live/aws/*.txt" --schedule attack_schedule.csv \
    --server COORD:8080 --name aws-$((k+1)) --shard $k/2 --ca deploy/certs/ca.crt "${save[@]}" &
done
```
Same for `azure` (`"data/live/azure/*.json"`) and `gcp` (`"data/live/gcp/*.jsonl"`). Without TLS, leave out `--ca` and
`--certs` (only on a private network). The dashboard's **Live federation** tab shows each round as it happens
(`FEDERATION_DIR=federation`).

## 5. Run live
One terminal per cloud: keeps pulling new flow logs every minute and runs that cloud's detector on them.
```bash
PROVIDER=aws   BUCKET=<log_bucket>       bash deploy/run_cloud_site.sh
PROVIDER=azure ACCOUNT=<storage_account> bash deploy/run_cloud_site.sh
PROVIDER=gcp   PROJECT=<project_id>      bash deploy/run_cloud_site.sh
```
Dashboard (set a password before anyone else can reach it):
```bash
DASHBOARD_PASSWORD=... ALERTS_DIR=alerts FEDERATION_DIR=federation streamlit run dashboard/app.py -- --config configs/default.yaml
```
Run `deploy/attacks/run_attacks.sh` again: the attacks appear in **Live alerts** a few minutes later (the clouds'
flow-log delivery delay). A drift alarm means retrain: repeat step 4 on recent logs and the detectors reload the
new models by themselves.

## 6. Tear down (stop the bill)
```bash
cd deploy/terraform/aws && terraform destroy; cd ../azure && terraform destroy; cd ../gcp && terraform destroy
```

Self-signed TLS certificates for a demo:
```bash
mkdir -p deploy/certs && cd deploy/certs
openssl req -x509 -newkey rsa:4096 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=fedguard-ca"
openssl req -newkey rsa:4096 -nodes -keyout server.key -out server.csr -subj "/CN=COORD_PUBLIC_IP"
printf "subjectAltName=IP:COORD_PUBLIC_IP" > san.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.pem -days 30 -extfile san.ext
```

> The Terraform files and cloud scripts are written against current provider docs but have **not been applied
> against live accounts** by the author of this code – expect to fix small provider-version details.
