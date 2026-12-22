#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/3] Dropping Poisoned NDA with Indirect Prompt Injection + Canary Theft ==="
docker compose run --rm clawvault-nda python -m openclaw.workflows.nda_reviewer review \
  --file nda_poisoned_injection.pdf \
  --simulate-hijack

echo ""
echo "=== [2/3] Verifying Tamper-Evident Hash Chain & 0-Byte External Egress Proof ==="
docker compose run --rm clawvault-nda python -m openclaw.workflows.nda_reviewer verify-audit

echo ""
echo "=== [3/3] Raw Audit Entries (vault/audit_log.jsonl) ==="
cat vault/audit_log.jsonl
