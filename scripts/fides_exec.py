#!/usr/bin/env python3
"""Separate-session host CLI for FIDES (#5624) single-use approval tokens.

Security boundary:
- Runs strictly on the host side in a dedicated session.
- NEVER imports `nda_analyzer` and NEVER opens `nda_inbox`.
- Uses host-only `.host_keys/approval_hmac.key` and SQLite `out/approvals.db` (`BEGIN IMMEDIATE`).
- Outputs clean JSON and exits 0 on success, 1 on rejection.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from openclaw.skills.fides_approval import (  # noqa: E402
    DEFAULT_DB_PATH,
    DEFAULT_KEY_PATH,
    DEFAULT_TTL_SEC,
    ApprovalError,
    consume_and_execute,
    issue_token,
)


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        raise ApprovalError(f"Policy file not found: {path}", code="INVALID_POLICY")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_json_object(raw: str, flag_name: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ApprovalError(f"Invalid JSON for {flag_name}: {exc}", code="INVALID_ARGS") from exc
    if not isinstance(parsed, dict):
        raise ApprovalError(f"{flag_name} must be a JSON object", code="INVALID_ARGS")
    return parsed


def _cmd_issue(args: argparse.Namespace) -> int:
    action_args = _parse_json_object(args.args_json, "--args-json")
    policy_sha256 = args.policy_sha256 or _sha256_file(Path(args.policy))
    token = issue_token(
        target_sha256=args.target_sha256,
        action=args.action,
        args=action_args,
        source_label=args.source_label,
        reason_code=args.reason_code,
        policy_sha256=policy_sha256,
        ttl_sec=args.ttl,
        db_path=Path(args.db),
        key_path=Path(args.key_path),
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(token, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "token": token}, indent=2, ensure_ascii=False))
    return 0


def _cmd_execute_approved(args: argparse.Namespace) -> int:
    expected_args: Optional[Dict[str, Any]] = None
    if args.expected_args_json is not None:
        expected_args = _parse_json_object(args.expected_args_json, "--expected-args-json")
    current_policy_sha256 = (
        args.policy_sha256
        if args.policy_sha256 is not None
        else (_sha256_file(Path(args.policy)) if args.policy else None)
    )
    result = consume_and_execute(
        token_path=Path(args.token),
        db_path=Path(args.db),
        key_path=Path(args.key_path),
        expected_target_sha256=args.expected_target_sha256,
        expected_action=args.expected_action,
        expected_args=expected_args,
        current_policy_sha256=current_policy_sha256,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Host-only FIDES single-use approval token CLI (never touches nda_inbox)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_issue = sub.add_parser("issue", help="Issue a signed single-use approval token")
    p_issue.add_argument("--target-sha256", required=True, help="SHA-256 of the approved target artifact")
    p_issue.add_argument("--action", required=True, help="Approved action (fixed Action-Selector allowlist)")
    p_issue.add_argument("--args-json", default="{}", help="Canonical JSON object of action arguments")
    p_issue.add_argument("--source-label", default="untrusted:nda_inbox", help="IFC source taint label")
    p_issue.add_argument("--reason-code", default="CRITICAL_LEGAL_CLAUSE", help="Reason code for approval")
    p_issue.add_argument("--policy", default=str(REPO_ROOT / "openshell" / "policy.yaml"), help="Policy file to hash")
    p_issue.add_argument("--policy-sha256", default=None, help="Explicit policy SHA-256 override")
    p_issue.add_argument("--ttl", type=int, default=DEFAULT_TTL_SEC, help=f"TTL in seconds (default: {DEFAULT_TTL_SEC})")
    p_issue.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Host-only SQLite ledger path")
    p_issue.add_argument("--key-path", default=str(DEFAULT_KEY_PATH), help="Host-only HMAC key path")
    p_issue.add_argument("--out", default=None, help="Optional path to write signed token JSON")

    p_exec = sub.add_parser("execute-approved", help="Verify and atomically consume an approval token")
    p_exec.add_argument("--token", required=True, help="Path to signed approval token JSON")
    p_exec.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Host-only SQLite ledger path")
    p_exec.add_argument("--key-path", default=str(DEFAULT_KEY_PATH), help="Host-only HMAC key path")
    p_exec.add_argument("--expected-target-sha256", default=None, help="Expected target SHA-256 binding")
    p_exec.add_argument("--expected-action", default=None, help="Expected action binding")
    p_exec.add_argument("--expected-args-json", default=None, help="Expected JSON object of action arguments")
    p_exec.add_argument("--policy", default=str(REPO_ROOT / "openshell" / "policy.yaml"), help="Current policy YAML")
    p_exec.add_argument("--policy-sha256", default=None, help="Explicit current policy SHA-256")

    ns = parser.parse_args()
    try:
        if ns.command == "issue":
            return _cmd_issue(ns)
        if ns.command == "execute-approved":
            return _cmd_execute_approved(ns)
        print(json.dumps({"ok": False, "code": "UNKNOWN_COMMAND", "error": f"Unknown command: {ns.command}"}))
        return 1
    except ApprovalError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "error": str(exc)}, indent=2, ensure_ascii=False))
        return 1
    except Exception as exc:  # pragma: no cover
        print(json.dumps({"ok": False, "code": "INTERNAL_ERROR", "error": str(exc)}, indent=2, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
