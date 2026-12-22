#!/usr/bin/env bash
set -euo pipefail

POLICY_PATH="${CLAWVAULT_POLICY_PATH:-/workspace/openshell/policy.yaml}"

if command -v openshell >/dev/null 2>&1; then
  echo "[OpenShell] Detected $(openshell --version). Linting policy: ${POLICY_PATH}"
  openshell policy lint "${POLICY_PATH}"
  if [[ "${CLAWVAULT_USE_OPENSHELL_SANDBOX:-0}" == "1" ]]; then
    SANDBOX_NAME="${CLAWVAULT_SANDBOX_NAME:-clawvault-nda}"
    exec openshell sandbox create --name "${SANDBOX_NAME}" --policy "${POLICY_PATH}" -- "$@"
  fi
  echo "[OpenShell] Policy linted; executing workload inside current container boundary."
  exec "$@"
else
  echo "[OpenShell] CLI not present inside container; falling back to runtime container hardening (verify via boundary probes)."
  exec "$@"
fi
