"""Standalone host-side verifier for vault/audit_log.jsonl hash chain & 0-byte egress."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from openclaw.skills.audit_chain import verify_audit_chain


def main() -> int:
    res = verify_audit_chain(
        log_path=ROOT / "vault" / "audit_log.jsonl",
        expected_policy_path=ROOT / "openshell" / "policy.yaml",
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
