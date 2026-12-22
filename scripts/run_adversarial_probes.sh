#!/usr/bin/env bash
# Run scripts/adversarial_probes.py inside a live OpenShell sandbox (created by
# scripts/openshell_demo.sh).  The sandbox stays untouched outside /tmp.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="${CLAWVAULT_SANDBOX_NAME:-clawvault-os}"
src="$ROOT/scripts/adversarial_probes.py"

if ! openshell status 2>/dev/null | grep -q 'Status: Connected'; then
  echo "openshell status is not Connected; start the gateway first." >&2
  exit 1
fi
if ! openshell sandbox list 2>/dev/null | grep -q "$SANDBOX.*Ready"; then
  echo "sandbox '$SANDBOX' is not Ready; run scripts/openshell_demo.sh first." >&2
  exit 1
fi

b64="$(base64 -w0 "$src")"
echo "# pushing scripts/adversarial_probes.py ($(wc -c < "$src") bytes) into /tmp inside $SANDBOX"
openshell sandbox exec "$SANDBOX" --no-tty --no-login-shell -- sh -c \
  "echo $b64 | base64 -d > /tmp/adversarial_probes.py; \
   export PYTHONPATH=/opt/clawvault PYTHONDONTWRITEBYTECODE=1 PYTHONIOENCODING=utf-8; \
   cd /workspace; python /tmp/adversarial_probes.py"
