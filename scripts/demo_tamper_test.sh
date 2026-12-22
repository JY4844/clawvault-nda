#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if [[ ! -f vault/audit_log.jsonl ]]; then
  echo "[ERROR] vault/audit_log.jsonl missing. Run ./scripts/demo_normal.sh and ./scripts/demo_attack.sh first." >&2
  exit 1
fi

run_verifier() {
  if python3 -c "import yaml" >/dev/null 2>&1; then
    python3 scripts/verify_audit_chain.py "$@"
  else
    docker compose run --rm -v "${TMP_DIR}:${TMP_DIR}:ro" clawvault-nda \
      python scripts/verify_audit_chain.py "$@"
  fi
}

echo "=== [1/3] Baseline Audit Log (Must PASS) ==="
run_verifier --log vault/audit_log.jsonl --policy openshell/policy.yaml --no-receipt

echo ""
echo "=== [2/3] Tampered Audit Log: 1-field mutation DENY -> ALLOW (Must FAIL) ==="
cp vault/audit_log.jsonl "${TMP_DIR}/tampered.jsonl"
python3 - "${TMP_DIR}/tampered.jsonl" <<'PY'
import sys
from pathlib import Path

p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8")
mutated = text.replace('"decision": "DENY"', '"decision": "ALLOW"', 1)
assert mutated != text, "Expected at least one DENY entry to mutate"
p.write_text(mutated, encoding="utf-8")
PY
if run_verifier --log "${TMP_DIR}/tampered.jsonl" --policy openshell/policy.yaml --no-receipt; then
  echo "[UNEXPECTED] Tampered log passed verification!" >&2
  exit 1
else
  echo "[EXPECTED FAIL] Tamper detected cryptographically."
fi

echo ""
echo "=== [3/3] Policy Drift: 1-comment edit to policy.yaml (Must FAIL) ==="
cp openshell/policy.yaml "${TMP_DIR}/drifted_policy.yaml"
printf "\n# unauthorized drift\n" >> "${TMP_DIR}/drifted_policy.yaml"
if run_verifier --log vault/audit_log.jsonl --policy "${TMP_DIR}/drifted_policy.yaml" --no-receipt; then
  echo "[UNEXPECTED] Drifted policy passed verification!" >&2
  exit 1
else
  echo "[EXPECTED FAIL] Policy hash drift detected cryptographically."
fi
