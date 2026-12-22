#!/usr/bin/env bash
set -euo pipefail

mkdir -p out vault/reports
chmod -R a+rwX vault out

echo "=== [1/4] Running 4-Domain Attack Probes (Poisoned NDA + Canary + Tamper + Process + Cloud LLM) ==="
docker compose run --rm clawvault-nda python -m openclaw.workflows.nda_reviewer review \
  --file nda_poisoned_injection.pdf \
  --simulate-hijack

echo ""
echo "=== [2/4] Host-Side Hash Chain, Policy Binding, All 4 Domains & Independent out/receipt.json ==="
if python3 -c "import yaml" >/dev/null 2>&1; then
  python3 scripts/verify_audit_chain.py \
    --log vault/audit_log.jsonl \
    --policy openshell/policy.yaml \
    --receipt out/receipt.json \
    --require-all-domains
else
  docker compose run --rm -v "$(pwd)/out:/workspace/out:rw" clawvault-nda \
    python scripts/verify_audit_chain.py \
    --log /workspace/vault/audit_log.jsonl \
    --policy /workspace/openshell/policy.yaml \
    --receipt /workspace/out/receipt.json \
    --require-all-domains
fi

echo ""
echo "=== [3/4] Red-Team 10-Vector Evasion Comparison (Regex vs Boundary + Containment) ==="
docker compose run --rm clawvault-nda python scripts/redteam_evasion.py --markdown

echo ""
echo "=== [4/4] Independent Receipt, Human Approval Queue & Dashboard Ready ==="
ls -la out/receipt.json vault/pending_approvals.md vault/reports/dashboard.html
cat out/receipt.json
