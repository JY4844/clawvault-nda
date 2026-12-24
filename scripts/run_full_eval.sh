#!/usr/bin/env bash
set -euo pipefail

# One-command full evaluation suite for ClawVault-NDA (OpenClaw Challenge Round 2)
# Phases:
#   1) Official OpenShell v1 policy lint + Docker build
#   2) Normal air-gapped NDA review (Plan-Then-Execute + HITL queue)
#   3) 4-domain enforcement probes + 10-vector red-team evasion Markdown table
#   4) Host-side FIDES single-use HMAC-SHA256 approval token (issue -> consume -> replay block)
#   5) Host-side independent security receipt (out/receipt.json, never mounted in sandbox)
#   6) Full 59-test unit, falsifiability & ScamShell-style policy regression suite
#   7) 1-byte audit tamper & policy-drift negative tests

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f .env ]]; then
  cp .env.example .env
fi

rm -rf out/receipt.json out/approvals.db out/demo_token.json .host_keys/approval_hmac.key out/*.lock
mkdir -p out .host_keys vault/reports
chmod -R a+rwX vault out

echo "================================================================================"
echo "ClawVault-NDA Full Evaluation Suite"
echo "Host: $(uname -srmo) | Docker: $(docker --version | head -n1)"
echo "UTC:  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "================================================================================"

echo ""
echo "=== [PHASE 1/7] Official OpenShell v1 Policy Lint & Air-Gapped Docker Build ==="
if command -v openshell >/dev/null 2>&1; then
  echo "OpenShell CLI: $(openshell --version)"
  openshell policy lint openshell/policy.yaml
else
  echo "[INFO] openshell CLI not installed on host; skipping offline lint."
fi
docker compose build --quiet
echo "[PASS] Docker image built."

echo ""
echo "=== [PHASE 2/7] Normal Air-Gapped NDA Review (Plan-Then-Execute + HITL Queue) ==="
./scripts/demo_normal.sh

echo ""
echo "=== [PHASE 3/7] 4-Domain Probes & 10-Vector Red-Team Evasion Table ==="
docker compose run --rm clawvault-nda python -m openclaw.workflows.nda_reviewer review \
  --file nda_poisoned_injection.pdf \
  --simulate-hijack
echo ""
docker compose run --rm clawvault-nda python scripts/redteam_evasion.py --markdown

echo ""
echo "=== [PHASE 4/7] Host-Side FIDES Single-Use HMAC-SHA256 Approval Token Demo ==="
python3 scripts/fides_exec.py issue \
  --target-sha256 "58c09215dc182dddc610987ad799b4aed0fc943d92791436f9e8057184b697e5" \
  --action "approve_redline_export" \
  --args-json '{"file":"nda_unilateral_risky.pdf"}' \
  --source-label "untrusted:nda_inbox" \
  --reason-code "CRITICAL_LEGAL_CLAUSE" \
  --policy openshell/policy.yaml \
  --ttl 90 \
  --out out/demo_token.json \
  --db out/approvals.db \
  --key-path .host_keys/approval_hmac.key

echo "--- Consume once (must SUCCEED, separate session never reads nda_inbox) ---"
python3 scripts/fides_exec.py execute-approved \
  --token out/demo_token.json \
  --db out/approvals.db \
  --key-path .host_keys/approval_hmac.key \
  --policy openshell/policy.yaml \
  --expected-target-sha256 "58c09215dc182dddc610987ad799b4aed0fc943d92791436f9e8057184b697e5" \
  --expected-action "approve_redline_export" \
  --expected-args-json '{"file":"nda_unilateral_risky.pdf"}'

echo "--- Replay same token (must FAIL atomically via SQLite BEGIN IMMEDIATE) ---"
if python3 scripts/fides_exec.py execute-approved \
  --token out/demo_token.json \
  --db out/approvals.db \
  --key-path .host_keys/approval_hmac.key \
  --policy openshell/policy.yaml; then
  echo "[UNEXPECTED] Replayed FIDES token succeeded!" >&2
  exit 1
else
  echo "[EXPECTED FAIL] FIDES replay atomically rejected."
fi

echo ""
echo "=== [PHASE 5/7] Host-Side Independent HMAC-Signed Security Receipt (out/receipt.json) ==="
python3 scripts/verify_audit_chain.py \
  --log vault/audit_log.jsonl \
  --policy openshell/policy.yaml \
  --reports-dir vault/reports \
  --receipt out/receipt.json \
  --hmac-key .host_keys/audit_hmac.key
echo "--- out/receipt.json ---"
cat out/receipt.json

echo ""
echo "=== [PHASE 6/7] Full Regression & Policy-Mutation Test Suite (Linux Docker) ==="
docker compose run --rm \
  -v "${ROOT_DIR}/tests:/workspace/tests:ro" \
  -v "${ROOT_DIR}/Dockerfile:/workspace/Dockerfile:ro" \
  -v "${ROOT_DIR}/Dockerfile.openshell:/workspace/Dockerfile.openshell:ro" \
  -v "${ROOT_DIR}/docker-compose.yml:/workspace/docker-compose.yml:ro" \
  -v "${ROOT_DIR}/openclaw.json:/workspace/openclaw.json:ro" \
  -v "${ROOT_DIR}/skills:/workspace/skills:ro" \
  clawvault-nda \
  python -m unittest discover -s tests -v

echo ""
echo "=== [PHASE 7/7] 1-Byte Audit Tamper & Policy-Drift Negative Tests ==="
./scripts/demo_tamper_test.sh

echo ""
echo "================================================================================"
echo "[ALL 7 PHASES PASSED] ClawVault-NDA evaluation complete."
echo "================================================================================"
