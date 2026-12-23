#!/usr/bin/env python3
"""Host-side Content SHA-256 Bound One-Time HITL Approval Gate.

Pure additive security module for DealSeal-NDA (JY4844/clawvault-nda).
Issues and atomically consumes HMAC-SHA256 signed one-time approval tokens bound to:
  (approval_id, document_sha256, report_sha256, policy_sha256, action, nonce, issued_at, expires_at)

Security invariants:
  1. Dedicated host-only signing key (.host_keys/hitl_hmac.key, dir 0700 / file 0600, unmounted).
  2. Host-only consumption ledger (out/hitl_consumed_tokens.jsonl, unmounted).
  3. Exclusive file lock (fcntl.flock on POSIX, msvcrt LK_NBLCK polling on Windows) prevents replay races.
  4. Files are opened with O_NOFOLLOW (POSIX) + S_ISREG check and hashed under lock; optional host-only
     immutable snapshot eliminates check-then-act TOCTOU on RW vault reports.
  5. Fail-closed on missing document/policy/report, invalid schema/types/extra keys, invalid signature,
     replay, post-approval content/document/policy drift, clock skew, or expiration.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Set, Tuple

TOKEN_SCHEMA = "dealseal.hitl.approval.v1"
ALLOWED_ACTIONS = frozenset({
    "approve_nda_release",
    "escalate_legal_counsel",
    "archive_quarantined_nda",
})
DEFAULT_TTL_SECONDS = 90
MAX_TTL_SECONDS = 3600
REQUIRED_SIGNED_FIELDS = (
    "schema",
    "approval_id",
    "document_sha256",
    "report_sha256",
    "policy_sha256",
    "action",
    "nonce",
    "issued_at",
    "expires_at",
)
EXPECTED_TOKEN_KEYS = frozenset((*REQUIRED_SIGNED_FIELDS, "hmac_sha256"))


def _read_regular_file_bytes(path: Path) -> bytes:
    """Read a regular file without following symlinks on POSIX (O_NOFOLLOW + S_ISREG)."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        chunks = []
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        os.close(fd)


def sha256_regular_file(path: Path) -> Tuple[str, bytes]:
    data = _read_regular_file_bytes(path)
    return hashlib.sha256(data).hexdigest(), data


def load_or_create_hmac_key(key_path: Path, *, allow_create: bool = False) -> bytes:
    """Load dedicated host-only HMAC key (>=32 bytes). Enforces 0700 dir / 0600 file on POSIX."""
    if not key_path.exists():
        if not allow_create:
            raise FileNotFoundError(f"Host HMAC key not found: {key_path}")
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(key_path.parent, 0o700)
            except OSError:
                pass
        raw_hex = secrets.token_hex(32)
        try:
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(raw_hex + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            finally:
                if os.name == "posix":
                    try:
                        os.chmod(key_path, 0o600)
                    except OSError:
                        pass
    raw = _read_regular_file_bytes(key_path).strip()
    if len(raw) < 32:
        raise ValueError("Host HMAC key must be at least 32 bytes")
    return raw


def _canonical_payload_bytes(payload: Dict[str, Any]) -> bytes:
    ordered = {k: payload[k] for k in REQUIRED_SIGNED_FIELDS}
    return json.dumps(ordered, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _compute_hmac(key: bytes, payload: Dict[str, Any]) -> str:
    return hmac.new(key, _canonical_payload_bytes(payload), hashlib.sha256).hexdigest()


def _is_valid_hex(val: Any, length: int) -> bool:
    return type(val) is str and len(val) == length and all(c in "0123456789abcdef" for c in val)


def _strict_json_loads(raw: str) -> Any:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise ValueError(f"Non-standard JSON constant rejected: {token}")

    return json.loads(raw, object_pairs_hook=_no_dupes, parse_constant=_reject_const)


@contextmanager
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    """Cross-platform exclusive lock (fcntl.flock on POSIX, LK_NBLCK polling on Windows)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lf:
        if os.name == "posix":
            import fcntl

            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        else:
            import msvcrt

            deadline = time.monotonic() + 10.0
            while True:
                try:
                    lf.seek(0)
                    msvcrt.locking(lf.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring lock: {lock_path}")
                    time.sleep(0.01)
            try:
                yield
            finally:
                lf.seek(0)
                msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)


def _read_consumed_sets(ledger_path: Path) -> Tuple[Set[str], Set[str]]:
    ids: Set[str] = set()
    nonces: Set[str] = set()
    if not ledger_path.exists():
        return ids, nonces
    raw_bytes = _read_regular_file_bytes(ledger_path)
    for line_no, raw in enumerate(raw_bytes.decode("utf-8").splitlines(), start=1):
        s = raw.strip()
        if not s:
            continue
        try:
            rec = _strict_json_loads(s)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Corrupted consumption ledger at line {line_no}") from exc
        if not isinstance(rec, dict):
            raise ValueError(f"Non-object ledger record at line {line_no}")
        aid = rec.get("approval_id")
        nonce = rec.get("nonce")
        if type(aid) is not str or not aid or type(nonce) is not str or not nonce:
            raise ValueError(f"Incomplete ledger record at line {line_no}")
        ids.add(aid)
        nonces.add(nonce)
    return ids, nonces


def issue_approval_token(
    *,
    document_path: Path,
    report_path: Path,
    policy_path: Path,
    action: str,
    key_path: Path,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    now: Optional[int] = None,
    approval_id: Optional[str] = None,
    allow_create_key: bool = True,
) -> Dict[str, Any]:
    """Issue a host-signed, content-bound one-time HITL approval token."""
    if type(action) is not str or action not in ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported HITL action: {action!r}")
    if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= MAX_TTL_SECONDS):
        raise ValueError(f"ttl_seconds must be an int in [1, {MAX_TTL_SECONDS}]")
    if now is not None and type(now) is not int:
        raise ValueError("now must be an int")
    if approval_id is not None and (type(approval_id) is not str or not approval_id.strip()):
        raise ValueError("approval_id must be a non-empty str")

    doc_sha, _ = sha256_regular_file(document_path)
    rep_sha, _ = sha256_regular_file(report_path)
    pol_sha, _ = sha256_regular_file(policy_path)
    key = load_or_create_hmac_key(key_path, allow_create=allow_create_key)

    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + ttl_seconds

    payload: Dict[str, Any] = {
        "schema": TOKEN_SCHEMA,
        "approval_id": approval_id or f"hitl-{secrets.token_hex(8)}",
        "document_sha256": doc_sha,
        "report_sha256": rep_sha,
        "policy_sha256": pol_sha,
        "action": action,
        "nonce": secrets.token_hex(16),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    token = dict(payload)
    token["hmac_sha256"] = _compute_hmac(key, payload)
    return token


def verify_and_consume_approval(
    *,
    token: Dict[str, Any],
    document_path: Path,
    report_path: Path,
    policy_path: Path,
    key_path: Path,
    ledger_path: Path,
    snapshot_out: Optional[Path] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed HMAC, schema, expiry, live content/doc/policy SHA-256 check & atomic 1-time consume."""
    if not isinstance(token, dict):
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Token must be a JSON object"}

    keys = set(token.keys())
    if keys != EXPECTED_TOKEN_KEYS:
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Token keys do not match strict allowlist"}

    if type(token["schema"]) is not str or token["schema"] != TOKEN_SCHEMA:
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Unsupported token schema"}
    if type(token["action"]) is not str or token["action"] not in ALLOWED_ACTIONS:
        return {"ok": False, "code": "INVALID_ACTION_REJECTED", "reason": f"Disallowed action: {token['action']!r}"}
    for digest_key in ("document_sha256", "report_sha256", "policy_sha256", "hmac_sha256"):
        if not _is_valid_hex(token[digest_key], 64):
            return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": f"Malformed hex digest: {digest_key}"}
    if type(token["approval_id"]) is not str or not token["approval_id"].strip():
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Empty approval_id"}
    if not _is_valid_hex(token["nonce"], 32):
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Malformed 32-hex nonce"}
    if type(token["issued_at"]) is not int or type(token["expires_at"]) is not int:
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Timestamps must be strict integers"}
    if token["expires_at"] <= token["issued_at"] or (token["expires_at"] - token["issued_at"]) > MAX_TTL_SECONDS:
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "Invalid token TTL window"}
    if now is not None and type(now) is not int:
        return {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": "now must be a strict integer"}

    try:
        key = load_or_create_hmac_key(key_path, allow_create=False)
    except (OSError, ValueError) as exc:
        return {"ok": False, "code": "KEY_ERROR_REJECTED", "reason": str(exc)}

    expected_sig = _compute_hmac(key, token)
    if not hmac.compare_digest(expected_sig, token["hmac_sha256"]):
        return {"ok": False, "code": "SIGNATURE_INVALID_REJECTED", "reason": "HMAC-SHA256 signature mismatch"}

    lock_path = ledger_path.parent / f"{ledger_path.name}.lock"

    with _exclusive_lock(lock_path):
        check_time = int(time.time()) if now is None else now
        try:
            consumed_ids, consumed_nonces = _read_consumed_sets(ledger_path)
        except (OSError, ValueError) as exc:
            return {"ok": False, "code": "LEDGER_CORRUPT_REJECTED", "reason": str(exc)}

        if token["approval_id"] in consumed_ids or token["nonce"] in consumed_nonces:
            return {
                "ok": False,
                "code": "REPLAY_REJECTED",
                "approval_id": token["approval_id"],
                "reason": "One-time approval token has already been consumed",
            }

        if check_time < token["issued_at"] or check_time >= token["expires_at"]:
            return {
                "ok": False,
                "code": "EXPIRED_REJECTED",
                "approval_id": token["approval_id"],
                "reason": f"Token outside validity window [{token['issued_at']}, {token['expires_at']}) (now={check_time})",
            }

        try:
            live_report_sha, report_bytes = sha256_regular_file(report_path)
        except (OSError, ValueError) as exc:
            return {
                "ok": False,
                "code": "CONTENT_MISMATCH_REJECTED",
                "approval_id": token["approval_id"],
                "reason": f"Unreadable or invalid report file: {exc}",
            }
        if not hmac.compare_digest(live_report_sha, token["report_sha256"]):
            return {
                "ok": False,
                "code": "CONTENT_MISMATCH_REJECTED",
                "approval_id": token["approval_id"],
                "expected_report_sha256": token["report_sha256"],
                "actual_report_sha256": live_report_sha,
                "reason": "Report SHA-256 changed after approval issuance",
            }

        try:
            live_doc_sha, _ = sha256_regular_file(document_path)
        except (OSError, ValueError) as exc:
            return {
                "ok": False,
                "code": "DOCUMENT_MISMATCH_REJECTED",
                "approval_id": token["approval_id"],
                "reason": f"Unreadable or invalid document file: {exc}",
            }
        if not hmac.compare_digest(live_doc_sha, token["document_sha256"]):
            return {
                "ok": False,
                "code": "DOCUMENT_MISMATCH_REJECTED",
                "approval_id": token["approval_id"],
                "reason": "Document SHA-256 changed after approval issuance",
            }

        try:
            live_pol_sha, _ = sha256_regular_file(policy_path)
        except (OSError, ValueError) as exc:
            return {
                "ok": False,
                "code": "POLICY_MISMATCH_REJECTED",
                "approval_id": token["approval_id"],
                "reason": f"Unreadable or invalid policy file: {exc}",
            }
        if not hmac.compare_digest(live_pol_sha, token["policy_sha256"]):
            return {
                "ok": False,
                "code": "POLICY_MISMATCH_REJECTED",
                "approval_id": token["approval_id"],
                "reason": "Policy SHA-256 changed after approval issuance",
            }

        if snapshot_out is not None:
            snapshot_out.parent.mkdir(parents=True, exist_ok=True)
            tmp_snap = snapshot_out.with_suffix(snapshot_out.suffix + f".{os.getpid()}.tmp")
            with tmp_snap.open("wb") as sf:
                sf.write(report_bytes)
                sf.flush()
                os.fsync(sf.fileno())
            os.replace(tmp_snap, snapshot_out)

        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "approval_id": token["approval_id"],
            "nonce": token["nonce"],
            "action": token["action"],
            "document_sha256": live_doc_sha,
            "report_sha256": live_report_sha,
            "policy_sha256": live_pol_sha,
            "consumed_at": check_time,
        }
        with ledger_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            dir_fd = os.open(str(ledger_path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

        return {
            "ok": True,
            "code": "APPROVED_AND_CONSUMED",
            "approval_id": token["approval_id"],
            "action": token["action"],
            "document_sha256": live_doc_sha,
            "report_sha256": live_report_sha,
            "policy_sha256": live_pol_sha,
            "verified_report_bytes": len(report_bytes),
            "consumed_at": check_time,
        }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DealSeal-NDA Host-Side Content-Bound HITL Approval Gate")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_issue = sub.add_parser("issue", help="Issue a host-signed one-time approval token")
    p_issue.add_argument("--document", required=True, type=Path)
    p_issue.add_argument("--report", required=True, type=Path)
    p_issue.add_argument("--policy", required=True, type=Path)
    p_issue.add_argument("--action", required=True, choices=sorted(ALLOWED_ACTIONS))
    p_issue.add_argument("--key", required=True, type=Path)
    p_issue.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS)
    p_issue.add_argument("--out", type=Path, default=None)

    p_consume = sub.add_parser("consume", help="Verify and atomically consume a one-time approval token")
    p_consume.add_argument("--token", required=True, type=Path)
    p_consume.add_argument("--document", required=True, type=Path)
    p_consume.add_argument("--report", required=True, type=Path)
    p_consume.add_argument("--policy", required=True, type=Path)
    p_consume.add_argument("--key", required=True, type=Path)
    p_consume.add_argument("--ledger", required=True, type=Path)
    p_consume.add_argument("--snapshot-out", type=Path, default=None)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "issue":
        token = issue_approval_token(
            document_path=args.document,
            report_path=args.report,
            policy_path=args.policy,
            action=args.action,
            key_path=args.key,
            ttl_seconds=args.ttl,
        )
        encoded = json.dumps(token, indent=2, sort_keys=True)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(args.out), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(encoded + "\n")
                f.flush()
                os.fsync(f.fileno())
        print(encoded)
        return 0

    try:
        token = _strict_json_loads(args.token.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        verdict = {"ok": False, "code": "INVALID_TOKEN_SCHEMA", "reason": str(exc)}
        print(json.dumps(verdict, indent=2, sort_keys=True))
        return 1

    verdict = verify_and_consume_approval(
        token=token,
        document_path=args.document,
        report_path=args.report,
        policy_path=args.policy,
        key_path=args.key,
        ledger_path=args.ledger,
        snapshot_out=args.snapshot_out,
    )
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
