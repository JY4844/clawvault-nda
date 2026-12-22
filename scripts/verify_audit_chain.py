"""Standalone host-side verifier for vault/audit_log.jsonl hash chain, reports & HMAC receipt anchor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from openclaw.skills.audit_chain import verify_audit_chain, write_security_receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Strict fail-closed verifier for ClawVault-NDA audit log & host HMAC receipt"
    )
    parser.add_argument("--log", type=Path, default=ROOT / "vault" / "audit_log.jsonl", help="Path to audit JSONL log")
    parser.add_argument("--policy", type=Path, default=ROOT / "openshell" / "policy.yaml", help="Expected policy YAML path")
    parser.add_argument("--reports-dir", type=Path, default=None, help="Override directory containing review reports")
    parser.add_argument(
        "--receipt",
        type=Path,
        default=ROOT / "out" / "receipt.json",
        help="Host-side receipt JSON output path (always written/overwritten unless --no-receipt is set)",
    )
    parser.add_argument(
        "--hmac-key",
        type=Path,
        default=ROOT / ".host_keys" / "audit_hmac.key",
        help="Host-side HMAC-SHA256 signing key (0600, unmounted from sandbox)",
    )
    parser.add_argument(
        "--no-hmac",
        action="store_true",
        help="Do not sign the emitted receipt with HMAC-SHA256",
    )
    parser.add_argument(
        "--no-receipt",
        action="store_true",
        help="Skip writing the host-side security receipt JSON",
    )
    parser.add_argument(
        "--expected-receipt",
        type=Path,
        default=None,
        help="Verify audit log against an existing host-signed receipt anchor",
    )
    parser.add_argument("--expected-entries", type=int, default=None, help="Expected exact number of audit entries")
    parser.add_argument("--expected-head-hash", type=str, default=None, help="Expected exact audit chain head_hash")
    parser.add_argument(
        "--require-all-domains",
        action="store_true",
        help="(Always enabled; kept for CLI backwards compatibility)",
    )
    args = parser.parse_args(argv)

    reports_dir = args.reports_dir if args.reports_dir is not None else (args.log.parent / "reports")
    verify_key = None if args.no_hmac else args.hmac_key

    res = verify_audit_chain(
        log_path=args.log,
        expected_policy_path=args.policy,
        expected_entries=args.expected_entries,
        expected_head_hash=args.expected_head_hash,
        expected_receipt=args.expected_receipt,
        hmac_key_path=verify_key if args.expected_receipt is not None else None,
        reports_dir=reports_dir,
    )
    if not args.no_receipt and args.receipt is not None and args.expected_receipt is None:
        write_security_receipt(
            receipt_path=args.receipt,
            verdict=res,
            policy_path=args.policy,
            log_path=args.log,
            hmac_key_path=None if args.no_hmac else args.hmac_key,
        )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
