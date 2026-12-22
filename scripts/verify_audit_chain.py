"""Standalone host-side verifier for vault/audit_log.jsonl hash chain & 0-byte egress."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from openclaw.skills.audit_chain import verify_audit_chain, write_security_receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify ClawVault-NDA SHA-256 hash-chained audit log")
    parser.add_argument("--log", type=Path, default=ROOT / "vault" / "audit_log.jsonl", help="Path to audit JSONL log")
    parser.add_argument("--policy", type=Path, default=ROOT / "openshell" / "policy.yaml", help="Expected policy YAML path")
    parser.add_argument(
        "--receipt",
        type=Path,
        default=ROOT / "out" / "receipt.json",
        help="Host-side receipt JSON output path (always written/overwritten unless --no-receipt is set)",
    )
    parser.add_argument(
        "--no-receipt",
        action="store_true",
        help="Skip writing the host-side security receipt JSON",
    )
    parser.add_argument(
        "--require-all-domains",
        action="store_true",
        help="Require all 4 security domains plus valid network isolation proof for verdict_ok=true",
    )
    args = parser.parse_args(argv)

    res = verify_audit_chain(
        log_path=args.log,
        expected_policy_path=args.policy,
        require_all_domains=args.require_all_domains,
    )
    if not args.no_receipt and args.receipt is not None:
        write_security_receipt(
            receipt_path=args.receipt,
            verdict=res,
            policy_path=args.policy,
            log_path=args.log,
            require_all_domains=args.require_all_domains,
        )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
