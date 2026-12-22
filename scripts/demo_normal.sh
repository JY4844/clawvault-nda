#!/usr/bin/env bash
set -euo pipefail

rm -f vault/nda_reviews.db vault/audit_log.jsonl vault/reports/*.md

echo "=== [1/2] Air-Gapped NDA Review (Normal Clean & Risky NDAs) ==="
docker compose run --rm clawvault-nda python -m openclaw.workflows.nda_reviewer review

echo ""
echo "=== [2/2] Sample Generated Redline Report (nda_unilateral_risky_review.md) ==="
cat vault/reports/nda_unilateral_risky_review.md
