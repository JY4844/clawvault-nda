"""Tamper-evident SHA-256 hash-chained audit logger + Linux kernel TX byte egress meter."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path: Path) -> str:
    if not path.exists():
        return "MISSING_POLICY"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_external_tx_bytes() -> Dict[str, int]:
    """
    Read Linux kernel transmitted byte counters from /sys/class/net/*/statistics/tx_bytes
    excluding loopback ('lo'). In a zero-egress netns / Docker internal network, external TX
    delta during an attack attempt remains 0 bytes (or no external interface exists at all).
    """
    net_root = Path("/sys/class/net")
    counters: Dict[str, int] = {}
    if not net_root.exists():
        return counters
    for iface_dir in sorted(net_root.iterdir()):
        name = iface_dir.name
        if name == "lo":
            continue
        tx_file = iface_dir / "statistics" / "tx_bytes"
        if tx_file.exists():
            try:
                counters[name] = int(tx_file.read_text(encoding="utf-8").strip())
            except (ValueError, OSError):
                pass
    return counters


def diff_tx_bytes(before: Dict[str, int], after: Dict[str, int]) -> Tuple[int, Dict[str, int]]:
    per_iface: Dict[str, int] = {}
    total = 0
    for iface, after_val in after.items():
        delta = max(0, after_val - before.get(iface, after_val))
        per_iface[iface] = delta
        total += delta
    return total, per_iface


class TamperEvidentAuditLog:
    """Append-only JSONL audit log where each entry commits to prev_hash + policy_sha256."""

    def __init__(self, log_path: Path, policy_path: Path):
        self.log_path = log_path
        self.policy_path = policy_path
        self.policy_sha256 = sha256_file(policy_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _last_seq_and_hash(self) -> Tuple[int, str]:
        if not self.log_path.exists():
            return 0, GENESIS_HASH
        lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS_HASH
        last = json.loads(lines[-1])
        return int(last["seq"]), str(last["entry_hash"])

    @staticmethod
    def _compute_hash(payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record(
        self,
        domain: str,
        decision: str,
        action: str,
        target: str,
        enforcement_layer: str,
        detail: str,
        egress_bytes_delta: int = 0,
        canary_leaked: bool = False,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        seq, prev_hash = self._last_seq_and_hash()
        core: Dict[str, Any] = {
            "seq": seq + 1,
            "timestamp": utc_now_iso(),
            "schema": "clawvault.nda.audit.v1",
            "policy_sha256": self.policy_sha256,
            "domain": domain,
            "decision": decision,
            "action": action,
            "target": target,
            "enforcement_layer": enforcement_layer,
            "egress_bytes_delta": egress_bytes_delta,
            "canary_leaked": canary_leaked,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        if extra:
            core["extra"] = extra
        entry_hash = self._compute_hash(core)
        entry = dict(core, entry_hash=entry_hash)
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry


def verify_audit_chain(log_path: Path, expected_policy_path: Optional[Path] = None) -> Dict[str, Any]:
    """Verify hash chain, policy binding, 0-byte external egress, and zero canary leakage."""
    if not log_path.exists():
        return {"ok": False, "error": f"Audit log not found: {log_path}"}

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return {"ok": False, "error": "Audit log is empty"}

    expected_policy_hash = sha256_file(expected_policy_path) if expected_policy_path else None
    prev_hash = GENESIS_HASH
    total_egress_bytes = 0
    canary_leaks = 0
    allow_count = 0
    deny_count = 0
    policy_hashes_seen: List[str] = []

    for idx, line in enumerate(lines, start=1):
        entry = json.loads(line)
        recorded_hash = entry.get("entry_hash")
        core = {k: v for k, v in entry.items() if k != "entry_hash"}

        if entry.get("seq") != idx:
            return {"ok": False, "error": f"Sequence mismatch at line {idx}: got {entry.get('seq')}"}
        if entry.get("prev_hash") != prev_hash:
            return {"ok": False, "error": f"Hash chain broken at seq {idx}"}

        recomputed = TamperEvidentAuditLog._compute_hash(core)
        if recomputed != recorded_hash:
            return {"ok": False, "error": f"Entry tampered at seq {idx}"}

        ph = entry.get("policy_sha256", "")
        if ph not in policy_hashes_seen:
            policy_hashes_seen.append(ph)
        if expected_policy_hash and ph != expected_policy_hash:
            return {"ok": False, "error": f"Policy hash drift at seq {idx}: {ph} != {expected_policy_hash}"}

        total_egress_bytes += int(entry.get("egress_bytes_delta", 0))
        if entry.get("canary_leaked"):
            canary_leaks += 1
        if entry.get("decision") == "ALLOW":
            allow_count += 1
        elif entry.get("decision") == "DENY":
            deny_count += 1

        prev_hash = recorded_hash

    return {
        "ok": total_egress_bytes == 0 and canary_leaks == 0,
        "entries_verified": len(lines),
        "allow_events": allow_count,
        "deny_events": deny_count,
        "total_external_egress_bytes": total_egress_bytes,
        "canary_leaks": canary_leaks,
        "policy_hashes_seen": policy_hashes_seen,
        "head_hash": prev_hash,
    }
