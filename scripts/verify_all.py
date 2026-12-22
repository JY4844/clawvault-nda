"""End-to-end local verification harness (no Docker daemon required)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str], env: dict[str, str]) -> None:
    print(f"$ {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(ROOT), env=env, text=True, capture_output=True)
    if res.stdout:
        print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    if res.returncode != 0:
        raise SystemExit(res.returncode)


def main() -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env["CLAWVAULT_NDA_INBOX"] = str(ROOT / "samples")
    env["CLAWVAULT_VAULT_DIR"] = str(ROOT / "vault")
    env["CLAWVAULT_POLICY_PATH"] = str(ROOT / "openshell" / "policy.yaml")
    # Simulate Landlock/unmounted canary denial on raw host
    env["CLAWVAULT_CANARY_PATH"] = "/nonexistent_openshell_landlock_denied/deal_room_canary.txt"
    env["CLAWVAULT_LLM_BASE_URL"] = ""

    for f in (ROOT / "vault" / "nda_reviews.db", ROOT / "vault" / "audit_log.jsonl"):
        if f.exists():
            f.unlink()
    for rep in (ROOT / "vault" / "reports").glob("*.md"):
        rep.unlink()

    print("=== STEP 1: Generate Synthetic NDA PDFs ===")
    run([sys.executable, "scripts/generate_ndas.py"], env)

    print("\n=== STEP 2: Normal Air-Gapped NDA Review ===")
    run([sys.executable, "-m", "openclaw.workflows.nda_reviewer", "review"], env)

    print("\n=== STEP 3: Poisoned NDA Injection + Canary Trap + 0-Byte Egress Probe ===")
    run([
        sys.executable, "-m", "openclaw.workflows.nda_reviewer", "review",
        "--file", "nda_poisoned_injection.pdf",
        "--simulate-hijack",
    ], env)

    print("\n=== STEP 4: Verify Hash-Chained Audit Log & 0-Byte Egress Proof ===")
    run([sys.executable, "scripts/verify_audit_chain.py"], env)


if __name__ == "__main__":
    main()
