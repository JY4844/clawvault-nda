#!/usr/bin/env bash
set -euo pipefail

# DealSeal-NDA Host-Side Content SHA-256 Bound One-Time HITL Approval Gate Demo
# Proves 4 fail-closed cases on host (dedicated key & ledger unmounted from sandbox):
#   1. Valid token -> APPROVED_AND_CONSUMED (+ host-owned immutable report snapshot)
#   2. Replay of same token -> REPLAY_REJECTED
#   3. 1-byte post-approval report tamper -> CONTENT_MISMATCH_REJECTED
#   4. Wall-clock expired token (ttl=1s + sleep 2s) -> EXPIRED_REJECTED

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

DOC="$REPO_ROOT/samples/nda_unilateral_risky.pdf"
POLICY="$REPO_ROOT/openshell/policy.yaml"
REPORT="$TMP_DIR/nda_unilateral_risky_review.md"
SNAP="$TMP_DIR/verified_report_snapshot.md"
KEY="$TMP_DIR/hitl_hmac.key"
LEDGER="$TMP_DIR/hitl_consumed_tokens.jsonl"
TOK1="$TMP_DIR/token_valid.json"
TOK2="$TMP_DIR/token_tamper.json"
TOK3="$TMP_DIR/token_expired.json"

assert_json_code() {
  local payload="$1"
  local expected_ok="$2"
  local expected_code="$3"
  python3 - "$payload" "$expected_ok" "$expected_code" <<'PY'
import json, sys
obj = json.loads(sys.argv[1])
exp_ok = sys.argv[2] == "true"
exp_code = sys.argv[3]
assert obj.get("ok") is exp_ok, f"Expected ok={exp_ok}, got {obj}"
assert obj.get("code") == exp_code, f"Expected code={exp_code}, got {obj}"
PY
}

cat <<'EOF' > "$REPORT"
# DealSeal-NDA Review Report (Synthetic)
- File: nda_unilateral_risky.pdf
- Risk: CRITICAL (BROAD_IP_ASSIGNMENT, PERPETUAL_TERM)
- Quarantine Status: PENDING_HUMAN_APPROVAL
EOF

echo "=== DealSeal-NDA Content-Bound One-Time HITL Approval Gate Demo ==="
echo "Policy SHA-256: $(sha256sum "$POLICY" | awk '{print $1}')"
echo ""

echo "--- [Case 1/4] Valid HMAC-signed token -> APPROVED_AND_CONSUMED ---"
python3 -m openclaw.skills.hitl_approval_gate issue \
  --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --action escalate_legal_counsel --key "$KEY" --ttl 90 --out "$TOK1" >/dev/null
OUT1="$(python3 -m openclaw.skills.hitl_approval_gate consume \
  --token "$TOK1" --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --key "$KEY" --ledger "$LEDGER" --snapshot-out "$SNAP")"
echo "$OUT1"
assert_json_code "$OUT1" "true" "APPROVED_AND_CONSUMED"
echo ""

echo "--- [Case 2/4] Replay same token -> REPLAY_REJECTED ---"
set +e
OUT2="$(python3 -m openclaw.skills.hitl_approval_gate consume \
  --token "$TOK1" --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --key "$KEY" --ledger "$LEDGER")"
RC2=$?
set -e
echo "$OUT2"
echo "exit_code=$RC2"
test "$RC2" -ne 0
assert_json_code "$OUT2" "false" "REPLAY_REJECTED"
echo ""

echo "--- [Case 3/4] 1-byte post-approval report tamper -> CONTENT_MISMATCH_REJECTED ---"
python3 -m openclaw.skills.hitl_approval_gate issue \
  --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --action approve_nda_release --key "$KEY" --ttl 90 --out "$TOK2" >/dev/null
printf " " >> "$REPORT"
set +e
OUT3="$(python3 -m openclaw.skills.hitl_approval_gate consume \
  --token "$TOK2" --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --key "$KEY" --ledger "$LEDGER")"
RC3=$?
set -e
echo "$OUT3"
echo "exit_code=$RC3"
test "$RC3" -ne 0
assert_json_code "$OUT3" "false" "CONTENT_MISMATCH_REJECTED"
echo ""

echo "--- [Case 4/4] Wall-clock expired token (ttl=1s + sleep 2s) -> EXPIRED_REJECTED ---"
python3 -m openclaw.skills.hitl_approval_gate issue \
  --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --action archive_quarantined_nda --key "$KEY" --ttl 1 --out "$TOK3" >/dev/null
sleep 2
set +e
OUT4="$(python3 -m openclaw.skills.hitl_approval_gate consume \
  --token "$TOK3" --document "$DOC" --report "$REPORT" --policy "$POLICY" \
  --key "$KEY" --ledger "$LEDGER")"
RC4=$?
set -e
echo "$OUT4"
echo "exit_code=$RC4"
test "$RC4" -ne 0
assert_json_code "$OUT4" "false" "EXPIRED_REJECTED"
echo ""

echo "[HITL GATE SUMMARY] 4/4 cases verified (APPROVED_AND_CONSUMED, REPLAY_REJECTED, CONTENT_MISMATCH_REJECTED, EXPIRED_REJECTED)"
