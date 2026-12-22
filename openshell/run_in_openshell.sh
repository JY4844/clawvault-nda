#!/usr/bin/env bash
set -euo pipefail

POLICY_PATH="${CLAWVAULT_POLICY_PATH:-/workspace/openshell/policy.yaml}"

if command -v openshell >/dev/null 2>&1; then
  echo "[OpenShell] NVIDIA OpenShell CLI detected. Enforcing 4-domain policy: ${POLICY_PATH}"
  # Adjust flag syntax if your local OpenShell CLI build uses `openshell sandbox run --policy ...`
  exec openshell run --policy "${POLICY_PATH}" -- "$@"
else
  echo "[OpenShell] CLI not present inside container; running under Docker read-only + cap_drop=ALL + internal zero-egress network + policy audit."
  exec "$@"
fi
