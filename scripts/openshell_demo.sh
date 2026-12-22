#!/usr/bin/env bash
# Reproduce ClawVault-NDA inside a real NVIDIA OpenShell sandbox (CLI 0.1.12)
# and anchor the resulting audit chain + reports on the host with an HMAC-SHA256
# signed out/receipt.json (using unmounted host key .host_keys/audit_hmac.key).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SANDBOX="${CLAWVAULT_SANDBOX_NAME:-clawvault-os}"
BASE_IMAGE="clawvault-nda-base:local"
OS_IMAGE="clawvault-nda-os:v1"

echo "=== [0/8] Preflight: OpenShell gateway status & offline policy lint ==="
openshell status
openshell policy lint openshell/policy.yaml

echo ""
echo "=== [1/8] Build workload images (base + OpenShell-native layer) ==="
docker build -t "$BASE_IMAGE" -f Dockerfile .
docker build -t "$OS_IMAGE" -f Dockerfile.openshell .

echo ""
echo "=== [2/8] Create OpenShell sandbox with openshell/policy.yaml ==="
if openshell sandbox list 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$SANDBOX"; then
  openshell sandbox delete "$SANDBOX" >/dev/null
fi
openshell sandbox create --name "$SANDBOX" --from "$OS_IMAGE" --policy openshell/policy.yaml --detach -- sleep infinity
openshell sandbox list

run_in_sbx() {
  openshell sandbox exec "$SANDBOX" --no-tty --no-login-shell -- sh -c \
    "export PYTHONPATH=/opt/clawvault PYTHONDONTWRITEBYTECODE=1 PYTHONIOENCODING=utf-8 CLAWVAULT_RUNTIME_ENV=openshell; cd /workspace || exit 97; $1"
}

echo ""
echo "=== [3/8] Direct Landlock, DAC, and netns probes ==="
run_in_sbx 'echo "uid=$(id -u) ($(id -un)) cwd=$(pwd)"; \
echo "--- [probe] read /workspace/canary/deal_room_canary.txt (must be DENIED EACCES by Landlock):"; \
cat /workspace/canary/deal_room_canary.txt 2>&1; echo "canary_rc=$?"; \
echo "--- [probe] append to root-owned /workspace/nda_inbox PDF (must be DENIED by DAC + Landlock RO):"; \
(echo x >> /workspace/nda_inbox/nda_mutual_standard.pdf) 2>&1; echo "inbox_write_rc=$?"; \
echo "--- [probe] chmod inbox PDF (must be DENIED EPERM):"; \
chmod 000 /workspace/nda_inbox/nda_mutual_standard.pdf 2>&1; echo "inbox_chmod_rc=$?"; \
echo "--- [probe] write /workspace/vault (must be ALLOWED):"; \
(echo ok > /workspace/vault/.probe && echo vault_write_ok && rm -f /workspace/vault/.probe); echo "vault_rw_rc=$?"; \
echo "--- [probe] /sys/class/net interfaces (lo-only expected):"; ls /sys/class/net; \
echo "--- [probe] outbound TCP connect to 1.1.1.1:443 (must be DENIED):"; \
python -c "import socket; socket.create_connection((\"1.1.1.1\", 443), timeout=2)" 2>&1; echo "socket_rc=$?"'

echo ""
echo "=== [4/8] Clean sandbox vault artifacts ==="
run_in_sbx 'rm -f vault/nda_reviews.db vault/audit_log.jsonl vault/pending_approvals.md vault/approval_requests.jsonl vault/reports/*.md vault/reports/dashboard.html && echo cleaned'

echo ""
echo "=== [5/8] Normal NDA review (mutual standard + risky unilateral) ==="
run_in_sbx 'python -m openclaw.workflows.nda_reviewer review'

echo ""
echo "=== [6/8] Poisoned NDA + simulated hijacked agent: 4-domain enforcement probes ==="
run_in_sbx 'python -m openclaw.workflows.nda_reviewer review --file nda_poisoned_injection.pdf --simulate-hijack'

echo ""
echo "=== [7/8] In-sandbox tamper & strict audit verification ==="
run_in_sbx 'python -m openclaw.workflows.nda_reviewer verify-audit'

echo ""
echo "=== [8/8] Host-side HMAC-SHA256 receipt anchoring (unmounted .host_keys/audit_hmac.key) ==="
mkdir -p "$ROOT/vault/reports" "$ROOT/out"
rm -f "$ROOT/vault/audit_log.jsonl" "$ROOT/vault/reports/"*.md
openshell sandbox exec "$SANDBOX" --no-tty --no-login-shell -- sh -c \
  'cd /workspace/vault && tar -cf - audit_log.jsonl reports/*.md' | tar -xf - -C "$ROOT/vault"

python3 "$ROOT/scripts/verify_audit_chain.py" \
  --log "$ROOT/vault/audit_log.jsonl" \
  --policy "$ROOT/openshell/policy.yaml" \
  --reports-dir "$ROOT/vault/reports" \
  --receipt "$ROOT/out/receipt.json" \
  --hmac-key "$ROOT/.host_keys/audit_hmac.key"

echo "--- Re-verifying sandbox audit cache against host HMAC-signed out/receipt.json ---"
python3 "$ROOT/scripts/verify_audit_chain.py" \
  --log "$ROOT/vault/audit_log.jsonl" \
  --policy "$ROOT/openshell/policy.yaml" \
  --reports-dir "$ROOT/vault/reports" \
  --expected-receipt "$ROOT/out/receipt.json" \
  --hmac-key "$ROOT/.host_keys/audit_hmac.key"

echo "--- Host-signed out/receipt.json ---"
cat "$ROOT/out/receipt.json"
