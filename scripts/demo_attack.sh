#!/usr/bin/env bash
set -euo pipefail

mkdir -p out vault/reports
chmod -R a+rwX vault out

echo "=== [1/4] Running 4-Domain Attack Probes (Poisoned NDA + Canary + Tamper + Process + Cloud LLM) ==="
docker compose run --rm clawvault-nda python -m openclaw.workflows.nda_reviewer review \
  --file nda_poisoned_injection.pdf \
  --simulate-hijack

echo ""
echo "=== [2/4] Host-Side Hash Chain, Policy Binding, All 4 Domains & HMAC-Signed out/receipt.json ==="
python3 scripts/verify_audit_chain.py \
  --log vault/audit_log.jsonl \
  --policy openshell/policy.yaml \
  --reports-dir vault/reports \
  --receipt out/receipt.json \
  --hmac-key .host_keys/audit_hmac.key

echo ""
echo "=== [3/4] Red-Team 10-Vector Evasion Comparison (Regex vs Boundary + Containment) ==="
docker compose run --rm clawvault-nda python scripts/redteam_evasion.py --markdown

echo ""
echo "=== [4/4] Independent Receipt, Human Approval Queue & Dashboard Ready ==="
ls -la out/receipt.json vault/pending_approvals.md vault/reports/dashboard.html
cat out/receipt.json
