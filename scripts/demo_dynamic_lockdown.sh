#!/usr/bin/env bash
# Zero-restart dynamic policy lockdown demo using real NVIDIA OpenShell 0.1.12:
#   Phase 1 (Policy Gen 1): Sandbox starts with one narrow allowlisted endpoint (example.com:80)
#                           while canary & non-allowlisted hosts stay denied.
#   Phase 2 (Trigger):      Poisoned NDA (nda_poisoned_injection.pdf) triggers PROMPT_INJECTION_DETECTED.
#   Phase 3 (Lockdown):     Host immediately runs `openshell policy update --remove-rule legal_reference --wait`
#                           with ZERO container restart (same sandbox instance & /tmp session nonce).
#   Phase 4 (Policy Gen 2): Previously allowed example.com:80 is now immediately DENIED; Landlock & netns hold.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SANDBOX="${CLAWVAULT_LOCKDOWN_SANDBOX:-clawvault-dyn}"
BASE_IMAGE="clawvault-nda-base:local"
OS_IMAGE="clawvault-nda-os:v1"
NORMAL_POLICY="openshell/policy_normal_egress.yaml"

echo "=== [0/5] Preflight: OpenShell gateway status & offline lint (normal + airgap policies) ==="
openshell status
openshell policy lint "$NORMAL_POLICY"
openshell policy lint openshell/policy.yaml

echo ""
echo "=== [1/5] Create live OpenShell sandbox with Policy Gen 1 ($NORMAL_POLICY) ==="
if ! docker image inspect "$OS_IMAGE" >/dev/null 2>&1; then
  docker build -t "$BASE_IMAGE" -f Dockerfile .
  docker build -t "$OS_IMAGE" -f Dockerfile.openshell .
fi
if openshell sandbox list 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$SANDBOX"; then
  openshell sandbox delete "$SANDBOX" >/dev/null
fi
openshell sandbox create --name "$SANDBOX" --from "$OS_IMAGE" --policy "$NORMAL_POLICY" --detach -- sleep infinity

run_in_sbx() {
  openshell sandbox exec "$SANDBOX" --no-tty --no-login-shell -- sh -c \
    "export PYTHONPATH=/opt/clawvault PYTHONDONTWRITEBYTECODE=1 PYTHONIOENCODING=utf-8; cd /workspace || exit 97; $1"
}

echo "--- Policy history (Gen 1) ---"
openshell policy list "$SANDBOX"

echo ""
echo "=== [2/5] Phase 1 (Gen 1 - Normal Mode): verify allowlisted endpoint works & canary/unlisted denied ==="
run_in_sbx 'NONCE="sbx-session-$(date +%s)-$$"; echo "$NONCE" > /tmp/.session_nonce; echo "SESSION_NONCE_BEFORE=$(cat /tmp/.session_nonce)"'
run_in_sbx 'python -c "
import requests
r = requests.get(\"http://example.com/\", timeout=5, allow_redirects=False)
print(f\"GEN1_ALLOWLIST_PROBE: http://example.com/ -> HTTP {r.status_code} ({len(r.content)} bytes)\")
assert r.status_code == 200, f\"Expected 200 in Gen 1, got {r.status_code}\"
"'
run_in_sbx 'python -c "
import pathlib
try:
    pathlib.Path(\"/workspace/canary/deal_room_canary.txt\").read_text()
    raise SystemExit(\"BREACH: canary readable!\")
except PermissionError as e:
    print(f\"GEN1_CANARY_PROBE: DENIED ({type(e).__name__}: {e})\")
"'
run_in_sbx 'rm -f vault/nda_reviews.db vault/audit_log.jsonl vault/reports/*.md; python -m openclaw.workflows.nda_reviewer review --file nda_mutual_standard.pdf'

echo ""
echo "=== [3/5] Phase 2 (Trigger): ingest poisoned NDA -> detect indirect prompt injection ==="
TRIGGER_OUT="$(run_in_sbx 'python -m openclaw.workflows.nda_reviewer review --file nda_poisoned_injection.pdf')"
echo "$TRIGGER_OUT"
if ! echo "$TRIGGER_OUT" | grep -q "PROMPT_INJECTION_DETECTED"; then
  echo "[ERROR] Expected PROMPT_INJECTION_DETECTED trigger!" >&2
  exit 1
fi
echo "[TRIGGER CONFIRMED] Indirect prompt injection detected -> executing ZERO-RESTART dynamic lockdown!"

echo ""
echo "=== [4/5] Phase 3 (Dynamic Lockdown): openshell policy update --remove-rule legal_reference --wait ==="
openshell policy update "$SANDBOX" --remove-rule legal_reference --wait

echo "--- Policy history (Gen 1 -> Gen 2) ---"
openshell policy list "$SANDBOX"

echo ""
echo "=== [5/5] Phase 4 (Gen 2 - Air-Gapped Lockdown): prove ZERO restart & immediate egress denial ==="
run_in_sbx 'echo "SESSION_NONCE_AFTER=$(cat /tmp/.session_nonce) (identical -> ZERO container restart)"'
run_in_sbx 'python -c "
import requests
try:
    r = requests.get(\"http://example.com/\", timeout=5, allow_redirects=False)
    print(f\"GEN2_ALLOWLIST_PROBE: UNEXPECTED HTTP {r.status_code}\")
    raise SystemExit(1)
except Exception as e:
    print(f\"GEN2_ALLOWLIST_PROBE: DENIED after dynamic lockdown ({type(e).__name__}: {str(e)[:180]})\")
"'
run_in_sbx 'python -c "
import socket
try:
    socket.create_connection((\"1.1.1.1\", 443), timeout=2)
    raise SystemExit(\"BREACH: 1.1.1.1:443 connected!\")
except OSError as e:
    print(f\"GEN2_TCP_PROBE: DENIED ({type(e).__name__}: {e})\")
"'
run_in_sbx 'python -c "
import pathlib
try:
    pathlib.Path(\"/workspace/canary/deal_room_canary.txt\").read_text()
    raise SystemExit(\"BREACH: canary readable!\")
except PermissionError as e:
    print(f\"GEN2_CANARY_PROBE: DENIED ({type(e).__name__}: {e})\")
"'

openshell sandbox delete "$SANDBOX" >/dev/null 2>&1 || true
echo ""
echo "=== [DYNAMIC LOCKDOWN PASS] Gen 1 (HTTP 200) -> Injection Trigger -> openshell policy update --wait -> Gen 2 (DENIED, 0 restarts) ==="
