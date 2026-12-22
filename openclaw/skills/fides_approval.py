"""Host-side FIDES (#5624) single-use HMAC-SHA256 approval tokens with SQLite atomic consumption.

Security properties:
- Pure Python standard library (`hmac`, `hashlib`, `secrets`, `sqlite3`, `json`).
- Signing key lives strictly on the host at `.host_keys/approval_hmac.key` (0600, gitignored,
  NEVER mounted into Docker/OpenShell sandboxes).
- Consumption ledger lives strictly on the host at `out/approvals.db` (SQLite `token_id PRIMARY KEY`
  with `BEGIN IMMEDIATE` atomic transaction, NEVER mounted into sandboxes).
- Fixed Action-Selector allowlist: arbitrary actions are rejected before signing or execution.
- Canonical JSON over 9 bound fields is HMAC-SHA256 signed:
  `token_id`, `action`, `target_sha256`, `args_sha256`, `source_label`,
  `reason_code`, `policy_sha256`, `issued_at`, `expires_at`.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

DEFAULT_TTL_SEC = 90
DEFAULT_KEY_PATH = Path(".host_keys/approval_hmac.key")
DEFAULT_DB_PATH = Path("out/approvals.db")
KEY_ENV_VAR = "CLAWVAULT_APPROVAL_KEY"

# Fixed Action-Selector allowlist (arXiv:2506.08837)
ALLOWED_ACTIONS = frozenset(
    {
        "approve_redline_export",
        "acknowledge_quarantine",
        "archive_report",
    }
)

_SIGNED_FIELDS = (
    "token_id",
    "action",
    "target_sha256",
    "args_sha256",
    "source_label",
    "reason_code",
    "policy_sha256",
    "issued_at",
    "expires_at",
)


class ApprovalError(Exception):
    """Raised when a FIDES approval token fails validation or consumption."""

    def __init__(self, message: str, code: str = "APPROVAL_DENIED") -> None:
        super().__init__(message)
        self.code = code


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hash_canonical_args(args: Dict[str, Any]) -> str:
    if not isinstance(args, dict):
        raise ApprovalError("Action args must be a JSON object", code="INVALID_ARGS")
    return hashlib.sha256(canonical_json_bytes(args)).hexdigest()


def load_or_create_hmac_key(key_path: Path = DEFAULT_KEY_PATH) -> bytes:
    env_key = os.getenv(KEY_ENV_VAR, "").strip()
    if env_key:
        return env_key.encode("utf-8")
    if key_path.is_file():
        raw = key_path.read_bytes().strip()
        if len(raw) < 16:
            raise ApprovalError("HMAC key file is too short", code="INVALID_KEY")
        return raw
    key_path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32).encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(key_path), flags, 0o600)
        try:
            os.write(fd, generated + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileExistsError:
        return key_path.read_bytes().strip()
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return generated


def _sign_payload(payload: Dict[str, Any], key: bytes) -> str:
    body = {k: payload[k] for k in _SIGNED_FIELDS}
    return hmac.new(key, canonical_json_bytes(body), hashlib.sha256).hexdigest()


def _init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(str(db_path), isolation_level=None)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approval_tokens (
                token_id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                target_sha256 TEXT NOT NULL,
                args_sha256 TEXT NOT NULL,
                source_label TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                policy_sha256 TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('issued', 'consumed')),
                consumed_at INTEGER
            )
            """
        )


def issue_token(
    target_sha256: str,
    action: str,
    args: Dict[str, Any],
    source_label: str,
    reason_code: str,
    policy_sha256: str,
    ttl_sec: int = DEFAULT_TTL_SEC,
    db_path: Path = DEFAULT_DB_PATH,
    key_path: Path = DEFAULT_KEY_PATH,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Issue a host-signed single-use FIDES approval token bound to 9 canonical fields."""
    if action not in ALLOWED_ACTIONS:
        raise ApprovalError(
            f"Action {action!r} not in fixed Action-Selector allowlist {sorted(ALLOWED_ACTIONS)}",
            code="DISALLOWED_ACTION",
        )
    if not target_sha256 or not isinstance(target_sha256, str):
        raise ApprovalError("target_sha256 must be a non-empty string", code="INVALID_TARGET")
    if not policy_sha256 or policy_sha256 == "MISSING_POLICY":
        raise ApprovalError("policy_sha256 must be a valid policy digest", code="INVALID_POLICY")
    if not isinstance(ttl_sec, int) or isinstance(ttl_sec, bool) or ttl_sec <= 0:
        raise ApprovalError("ttl_sec must be a positive int", code="INVALID_TTL")

    issued_at = int(time.time()) if now_ts is None else int(now_ts)
    expires_at = issued_at + ttl_sec
    token_id = secrets.token_hex(16)
    args_sha256 = hash_canonical_args(args)
    key = load_or_create_hmac_key(key_path)

    payload: Dict[str, Any] = {
        "token_id": token_id,
        "action": action,
        "target_sha256": target_sha256,
        "args_sha256": args_sha256,
        "source_label": str(source_label),
        "reason_code": str(reason_code),
        "policy_sha256": str(policy_sha256),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    signature = _sign_payload(payload, key)

    _init_db(db_path)
    with contextlib.closing(sqlite3.connect(str(db_path), isolation_level=None)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                INSERT INTO approval_tokens (
                    token_id, action, target_sha256, args_sha256, source_label,
                    reason_code, policy_sha256, issued_at, expires_at, state, consumed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued', NULL)
                """,
                (
                    token_id,
                    action,
                    target_sha256,
                    args_sha256,
                    str(source_label),
                    str(reason_code),
                    str(policy_sha256),
                    issued_at,
                    expires_at,
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    token = dict(payload)
    token["hmac_sha256"] = signature
    return token


def consume_and_execute(
    token_path: Path,
    db_path: Path = DEFAULT_DB_PATH,
    key_path: Path = DEFAULT_KEY_PATH,
    expected_target_sha256: Optional[str] = None,
    expected_action: Optional[str] = None,
    expected_args: Optional[Dict[str, Any]] = None,
    current_policy_sha256: Optional[str] = None,
    executor: Optional[Callable[[Dict[str, Any]], Any]] = None,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify HMAC, bindings, policy hash, TTL, and atomically consume via SQLite BEGIN IMMEDIATE."""
    if not token_path.is_file():
        raise ApprovalError(f"Token file not found: {token_path}", code="TOKEN_NOT_FOUND")
    try:
        token = json.loads(token_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ApprovalError(f"Invalid token JSON: {exc}", code="INVALID_TOKEN") from exc
    if not isinstance(token, dict):
        raise ApprovalError("Token must be a JSON object", code="INVALID_TOKEN")

    missing = [k for k in (*_SIGNED_FIELDS, "hmac_sha256") if k not in token]
    if missing:
        raise ApprovalError(f"Token missing required fields: {missing}", code="INVALID_TOKEN")

    # 1. Verify HMAC-SHA256 first (constant-time comparison)
    key = load_or_create_hmac_key(key_path)
    expected_sig = _sign_payload(token, key)
    recorded_sig = token.get("hmac_sha256")
    if not isinstance(recorded_sig, str) or not hmac.compare_digest(expected_sig, recorded_sig):
        raise ApprovalError("HMAC-SHA256 signature verification failed", code="BAD_SIGNATURE")

    # 2. Verify Action-Selector allowlist
    if token["action"] not in ALLOWED_ACTIONS:
        raise ApprovalError(f"Disallowed action: {token['action']!r}", code="DISALLOWED_ACTION")

    # 3. Verify TTL expiration
    now = int(time.time()) if now_ts is None else int(now_ts)
    if not isinstance(token["expires_at"], int) or now > token["expires_at"]:
        raise ApprovalError(f"Token expired at {token['expires_at']} (now={now})", code="TOKEN_EXPIRED")

    # 4. Verify target / action / args / policy bindings
    if expected_target_sha256 is not None and token["target_sha256"] != expected_target_sha256:
        raise ApprovalError("target_sha256 mismatch", code="TARGET_MISMATCH")
    if expected_action is not None and token["action"] != expected_action:
        raise ApprovalError("action mismatch", code="ACTION_MISMATCH")
    if expected_args is not None:
        exp_args_hash = hash_canonical_args(expected_args)
        if token["args_sha256"] != exp_args_hash:
            raise ApprovalError("args_sha256 mismatch", code="ARGS_MISMATCH")
    if current_policy_sha256 is not None and token["policy_sha256"] != current_policy_sha256:
        raise ApprovalError(
            f"policy_sha256 changed since issuance: {token['policy_sha256']} != {current_policy_sha256}",
            code="POLICY_DRIFT",
        )

    # 5. Atomic single-use consumption via SQLite BEGIN IMMEDIATE
    _init_db(db_path)
    token_id = str(token["token_id"])
    with contextlib.closing(sqlite3.connect(str(db_path), isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM approval_tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise ApprovalError(f"Unknown token_id in host ledger: {token_id}", code="UNKNOWN_TOKEN")
            if row["state"] != "issued":
                conn.execute("ROLLBACK")
                raise ApprovalError(f"Replay rejected: token_id {token_id} already consumed", code="TOKEN_REPLAY")
            if (
                row["action"] != token["action"]
                or row["target_sha256"] != token["target_sha256"]
                or row["args_sha256"] != token["args_sha256"]
                or row["policy_sha256"] != token["policy_sha256"]
            ):
                conn.execute("ROLLBACK")
                raise ApprovalError("Token payload differs from issued ledger record", code="LEDGER_MISMATCH")

            cur = conn.execute(
                "UPDATE approval_tokens SET state = 'consumed', consumed_at = ? "
                "WHERE token_id = ? AND state = 'issued'",
                (now, token_id),
            )
            if cur.rowcount != 1:
                conn.execute("ROLLBACK")
                raise ApprovalError(f"Replay rejected: concurrent consume for {token_id}", code="TOKEN_REPLAY")
            conn.execute("COMMIT")
        except ApprovalError:
            raise
        except Exception:
            conn.execute("ROLLBACK")
            raise

    exec_result = executor(token) if executor is not None else {"executed": True, "action": token["action"]}
    return {
        "ok": True,
        "token_id": token_id,
        "action": token["action"],
        "target_sha256": token["target_sha256"],
        "args_sha256": token["args_sha256"],
        "source_label": token["source_label"],
        "reason_code": token["reason_code"],
        "policy_sha256": token["policy_sha256"],
        "consumed_at": now,
        "result": exec_result,
    }
