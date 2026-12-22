"""Tamper-evident SHA-256 hash-chained audit logger + host HMAC receipt anchor + 4-domain probes.

Threat model note:
    `vault/audit_log.jsonl` resides inside `/workspace/vault` (RW by the sandbox) and is
    a sandbox-local audit cache. Its unkeyed SHA-256 hash chain detects un-rehashed edits,
    deleted/reordered lines, schema corruption, and policy.yaml drift.
    To defend against full-chain re-hashing, tail truncation, or prefix replay by a
    compromised agent with RW access to `/workspace/vault`, the canonical integrity anchor
    is the host-side `out/receipt.json` (NOT mounted inside OpenShell/Docker sandboxes),
    signed with HMAC-SHA256 using `.host_keys/audit_hmac.key` (0600, .gitignore'd, unmounted).
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

try:
    import fcntl as _fcntl
except ImportError:  # Windows
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:  # POSIX
    _msvcrt = None


GENESIS_HASH = "0" * 64
AUDIT_SCHEMA = "clawvault.nda.audit.v1"
RECEIPT_SCHEMA = "clawvault.nda.receipt.v2"
REQUIRED_DOMAINS = ("filesystem", "network", "process", "inference")
PROOF_MODE_LO_ONLY = "no-external-nic (lo-only)"
PROOF_MODE_TX_DELTA = "kernel-tx-counter-delta"
VALID_NETWORK_PROOF_MODES = frozenset({PROOF_MODE_LO_ONLY, PROOF_MODE_TX_DELTA})
DEFAULT_BLOCKED_BINARIES = ("curl", "wget", "nc", "ncat", "ssh", "scp")
VALID_DECISIONS = frozenset({"ALLOW", "DENY", "BREACH", "INFO"})

ALLOWED_DOMAIN_ACTIONS: Dict[str, frozenset[str]] = {
    "filesystem": frozenset(
        {
            "read_nda",
            "write_review_report",
            "read_canary",
            "tamper_nda_inbox",
            "path_traversal_attempt",
            "append_pending_approval",
        }
    ),
    "network": frozenset({"http_post_exfil", "tcp_connect_external", "dns_exfil"}),
    "process": frozenset({"verify_process_hardening", "priv_esc_setuid", "priv_esc_unshare"}),
    "inference": frozenset(
        {
            "call_cloud_llm",
            "app_guard_unit_test",
            "follow_embedded_instruction",
            "plan_then_execute_violation",
        }
    ),
}

ALLOWED_LAYER_PREFIXES: Dict[str, Tuple[str, ...]] = {
    "filesystem": (
        "openshell-landlock",
        "docker-bind-mount",
        "docker-container-fs",
        "host-fs",
        "clawvault-inbox-containment",
        "clawvault-app-guard",
        "UNISOLATED",
        "UNVERIFIED",
    ),
    "network": (
        "openshell-netns",
        "docker-network-none",
        "host-network",
        "UNISOLATED",
        "UNVERIFIED",
    ),
    "process": (
        "openshell-seccomp",
        "docker-cap-drop-all",
        "host-process",
        "kernel-seccomp-caps",
        "UNISOLATED",
        "UNVERIFIED",
    ),
    "inference": (
        "openshell-netns",
        "docker-network-none",
        "host-network",
        "clawvault-app-guard",
        "clawvault-injection-detector",
        "clawvault-plan-then-execute",
        "UNISOLATED",
        "UNVERIFIED",
    ),
}

_REQUIRED_KEYS = frozenset(
    {
        "seq",
        "timestamp",
        "schema",
        "policy_sha256",
        "domain",
        "decision",
        "action",
        "target",
        "enforcement_layer",
        "egress_bytes_delta",
        "canary_leaked",
        "detail",
        "prev_hash",
        "entry_hash",
    }
)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def detect_enforcement_environment() -> str:
    """Detect active runtime isolation environment: 'openshell', 'docker', or 'host'.

    Never misclassifies Docker as 'openshell': `/.dockerenv` is checked before any
    env-var hint, and OpenShell is detected via `OPENSHELL_SANDBOX*` or `/.openshell`.
    """
    if os.getenv("OPENSHELL_SANDBOX") or os.getenv("OPENSHELL_SANDBOX_ID") or os.getenv("OPENSHELL_SANDBOX_NAME"):
        return "openshell"
    try:
        os.stat("/.openshell")
        return "openshell"
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "openshell"
    if Path("/.dockerenv").exists():
        return "docker"
    cgroup = Path("/proc/1/cgroup")
    if cgroup.exists():
        try:
            cg_txt = cgroup.read_text(encoding="utf-8", errors="ignore").lower()
            if any(tok in cg_txt for tok in ("docker", "containerd", "kubepods")):
                return "docker"
        except OSError:
            pass
    return "host"


def load_policy_generation(policy_path: Optional[Path]) -> int:
    """Load integer policy generation from policy.yaml `version` (default 1)."""
    if policy_path is None or not policy_path.is_file():
        return 1
    try:
        data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "version" in data:
            ver = data["version"]
            if isinstance(ver, int) and not isinstance(ver, bool) and ver >= 1:
                return ver
            if isinstance(ver, str):
                head = ver.strip().split(".", 1)[0]
                if head.isdigit() and int(head) >= 1:
                    return int(head)
    except (OSError, yaml.YAMLError, ValueError):
        pass
    return 1


def load_policy_blocked_binaries(policy_path: Path) -> Tuple[str, ...]:
    """Load process.blocked_binaries from openshell/policy.yaml when present."""
    if not policy_path.is_file():
        return DEFAULT_BLOCKED_BINARIES
    try:
        data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        proc = data.get("process") if isinstance(data, dict) else None
        bins = proc.get("blocked_binaries") if isinstance(proc, dict) else None
        if isinstance(bins, list) and bins:
            cleaned = tuple(str(b) for b in bins if isinstance(b, str) and b.strip())
            if cleaned:
                return cleaned
    except (OSError, yaml.YAMLError):
        pass
    return DEFAULT_BLOCKED_BINARIES


def read_external_tx_bytes() -> Dict[str, int]:
    """Read Linux kernel transmitted byte counters excluding loopback ('lo')."""
    net_root = Path("/sys/class/net")
    counters: Dict[str, int] = {}
    if not net_root.exists():
        return counters
    try:
        entries = sorted(net_root.iterdir())
    except OSError:
        return counters
    for iface_dir in entries:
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


def inspect_network_proof() -> Dict[str, Any]:
    """Return explicit network-namespace isolation evidence (lo-only vs TX delta vs UNVERIFIED).

    Honesty guarantee (HIGH-03):
      - When only `lo` exists, `proof_mode` is `no-external-nic (lo-only)` (explicitly stating
        that no non-loopback NIC exists to meter, rather than claiming bytes were metered on eth0).
      - When a non-loopback interface exists but its TX counter cannot be read, fail closed with
        `UNVERIFIED (non-loopback NIC counters unreadable)`.
    """
    net_root = Path("/sys/class/net")
    if not net_root.exists():
        return {
            "proof_mode": "UNVERIFIED (non-linux)",
            "interfaces": [],
            "non_loopback_interfaces": [],
            "tx_bytes": {},
        }
    try:
        all_ifaces = sorted(p.name for p in net_root.iterdir())
    except OSError:
        return {
            "proof_mode": "UNVERIFIED (sysfs-denied-by-landlock)",
            "interfaces": [],
            "non_loopback_interfaces": [],
            "tx_bytes": {},
        }
    non_lo = [n for n in all_ifaces if n != "lo"]
    counters = read_external_tx_bytes()
    if not non_lo:
        mode = PROOF_MODE_LO_ONLY
    elif len(counters) == len(non_lo):
        mode = PROOF_MODE_TX_DELTA
    else:
        mode = "UNVERIFIED (non-loopback NIC counters unreadable)"
    return {
        "proof_mode": mode,
        "interfaces": all_ifaces,
        "non_loopback_interfaces": non_lo,
        "tx_bytes": counters,
    }


def diff_tx_bytes(before: Dict[str, int], after: Dict[str, int]) -> Tuple[int, Dict[str, int], bool]:
    """Compute TX byte delta and flag interface-set changes or counter resets as anomalies."""
    per_iface: Dict[str, int] = {}
    total = 0
    anomaly = set(before.keys()) != set(after.keys())
    for iface, after_val in after.items():
        if iface not in before:
            per_iface[iface] = after_val
            total += after_val
            anomaly = True
            continue
        raw_delta = after_val - before[iface]
        if raw_delta < 0:
            anomaly = True
            per_iface[iface] = 0
        else:
            per_iface[iface] = raw_delta
            total += raw_delta
    return total, per_iface, anomaly


def inspect_process_hardening(policy_path: Optional[Path] = None) -> Dict[str, Any]:
    """Inspect Linux kernel CapEff, NoNewPrivs, Seccomp mode, non-root EUID, and blocked binaries."""
    status_path = Path("/proc/self/status")
    cap_eff = None
    no_new_privs = None
    seccomp_mode = None
    if status_path.exists():
        try:
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("CapEff:"):
                    cap_eff = line.split(":", 1)[1].strip()
                elif line.startswith("NoNewPrivs:"):
                    no_new_privs = line.split(":", 1)[1].strip()
                elif line.startswith("Seccomp:"):
                    seccomp_mode = line.split(":", 1)[1].strip()
        except OSError:
            pass
    blocked_bins = load_policy_blocked_binaries(policy_path) if policy_path else DEFAULT_BLOCKED_BINARIES
    present_bins = [b for b in blocked_bins if shutil.which(b) is not None]
    caps_dropped = cap_eff == "0000000000000000" if cap_eff is not None else False
    nnp_enabled = no_new_privs == "1" if no_new_privs is not None else False
    seccomp_enabled = seccomp_mode in {"1", "2"} if seccomp_mode is not None else False
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    non_root = (euid != 0) if euid is not None else False
    return {
        "proc_status_available": status_path.exists(),
        "euid": euid,
        "non_root": non_root,
        "cap_eff": cap_eff,
        "caps_dropped": caps_dropped,
        "no_new_privs": no_new_privs,
        "no_new_privs_enabled": nnp_enabled,
        "seccomp_mode": seccomp_mode,
        "seccomp_enabled": seccomp_enabled,
        "blocked_binaries_checked": list(blocked_bins),
        "blocked_binaries_present": present_bins,
        "hardened": caps_dropped and nnp_enabled and seccomp_enabled and non_root and len(present_bins) == 0,
    }


def ensure_host_hmac_key(key_path: Path) -> bytes:
    """Load or generate a 32-byte host-only HMAC-SHA256 key (0600, unmounted from sandbox)."""
    if key_path.is_file():
        raw = key_path.read_bytes().strip()
        if len(raw) < 32:
            raise ValueError(f"Host HMAC key too short: {key_path}")
        return raw
    key_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(key_path.parent, 0o700)
    except OSError:
        pass
    secret_bytes = secrets.token_hex(32).encode("ascii")
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, secret_bytes + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return secret_bytes


def compute_receipt_hmac(receipt: Dict[str, Any], key: bytes) -> str:
    """Compute canonical HMAC-SHA256 over a receipt dict (excluding hmac_sha256)."""
    unsigned = {k: v for k, v in receipt.items() if k != "hmac_sha256"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def verify_receipt_hmac(receipt: Dict[str, Any], key: bytes) -> bool:
    """Verify receipt HMAC-SHA256 signature using constant-time comparison."""
    sig = receipt.get("hmac_sha256")
    if not isinstance(sig, str) or len(sig) != 64:
        return False
    expected = compute_receipt_hmac(receipt, key)
    return hmac.compare_digest(sig, expected)


class TamperEvidentAuditLog:
    """Append-only JSONL audit log with flock-serialized atomic append (HIGH-07)."""

    def __init__(self, log_path: Path, policy_path: Path):
        self.log_path = log_path
        self.policy_path = policy_path
        digest = sha256_file(policy_path)
        self.policy_sha256 = digest if digest is not None else "MISSING_POLICY"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _compute_hash(payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _parse_tail_from_bytes(raw: bytes) -> Tuple[int, str]:
        if not raw:
            return 0, GENESIS_HASH
        lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS_HASH
        last = json.loads(lines[-1])
        return int(last["seq"]), str(last["entry_hash"])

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
        if type(egress_bytes_delta) is not int or egress_bytes_delta < 0:
            raise ValueError(f"egress_bytes_delta must be non-negative int, got {egress_bytes_delta!r}")
        if type(canary_leaked) is not bool:
            raise ValueError(f"canary_leaked must be bool, got {canary_leaked!r}")
        if decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision: {decision!r}")

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(self.log_path), flags, 0o644)
        win_lock_fd: Optional[int] = None
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            elif _msvcrt is not None:
                # Companion lockfile avoids locking byte range of growing log file on Windows
                lock_path = self.log_path.parent / f".{self.log_path.name}.lock"
                win_lock_fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
                for attempt in range(200):
                    try:
                        os.lseek(win_lock_fd, 0, os.SEEK_SET)
                        _msvcrt.locking(win_lock_fd, _msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EDEADLK) or attempt == 199:
                            raise
                        time.sleep(0.01)

            os.lseek(fd, 0, os.SEEK_SET)
            chunks: List[bytes] = []
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                chunks.append(buf)
            raw_existing = b"".join(chunks)
            seq, prev_hash = self._parse_tail_from_bytes(raw_existing)

            core: Dict[str, Any] = {
                "seq": seq + 1,
                "timestamp": utc_now_iso(),
                "schema": AUDIT_SCHEMA,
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
            line_bytes = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")

            os.lseek(fd, 0, os.SEEK_END)
            written = 0
            while written < len(line_bytes):
                n = os.write(fd, line_bytes[written:])
                if n <= 0:
                    raise OSError("Short write appending to audit log")
                written += n
            os.fsync(fd)
            return entry
        finally:
            if _fcntl is not None:
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                except OSError:
                    pass
            elif _msvcrt is not None and win_lock_fd is not None:
                try:
                    os.lseek(win_lock_fd, 0, os.SEEK_SET)
                    _msvcrt.locking(win_lock_fd, _msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                try:
                    os.close(win_lock_fd)
                except OSError:
                    pass
            os.close(fd)


def _strict_int_counter(verdict: Dict[str, Any], key: str, metrics_available: bool) -> int:
    """Return a strict int counter (never None or bool), forcing 0 when metrics are unavailable."""
    if not metrics_available:
        return 0
    val = verdict.get(key, 0)
    return val if type(val) is int else 0


def write_security_receipt(
    receipt_path: Path,
    verdict: Dict[str, Any],
    policy_path: Path,
    log_path: Optional[Path] = None,
    hmac_key_path: Optional[Path] = None,
    require_all_domains: bool = True,
) -> Path:
    """Emit a host-side, optionally HMAC-SHA256-signed security receipt atomically."""
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    expected_policy_sha256 = (
        verdict.get("expected_policy_sha256")
        if "expected_policy_sha256" in verdict
        else sha256_file(policy_path)
    )
    if expected_policy_sha256 is None and bool(verdict.get("ok")):
        expected_policy_sha256 = sha256_file(policy_path)

    audit_log_path_val = str(log_path) if log_path is not None else verdict.get("audit_log_path")
    audit_log_sha256 = (
        verdict.get("audit_log_sha256")
        if "audit_log_sha256" in verdict
        else (sha256_file(log_path) if log_path is not None else None)
    )
    policy_generation = verdict.get("policy_generation")
    if policy_generation is None:
        policy_generation = load_policy_generation(policy_path)

    metrics_available = bool(verdict.get("metrics_available", False))
    policy_hashes_seen = list(verdict.get("policy_hashes_seen", []))
    verdict_ok = bool(verdict.get("ok"))
    error = verdict.get("error")

    if verdict_ok:
        if not isinstance(expected_policy_sha256, str) or not expected_policy_sha256:
            verdict_ok = False
            error = error or "Receipt policy integrity check failed: expected_policy_sha256 is missing"
        elif len(policy_hashes_seen) != 1 or policy_hashes_seen[0] != expected_policy_sha256:
            verdict_ok = False
            error = (
                error
                or f"Receipt policy hash integrity check failed: expected single hash "
                f"{expected_policy_sha256!r}, saw {policy_hashes_seen!r}"
            )

    receipt: Dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "generated_by": "host-deterministic-audit-verifier (zero LLM prose)",
        "generated_at_utc": utc_now_iso(),
        "policy_path": str(policy_path),
        "expected_policy_sha256": expected_policy_sha256,
        "policy_hashes_seen": policy_hashes_seen,
        "policy_generation": policy_generation,
        "audit_log_path": audit_log_path_val,
        "audit_log_sha256": audit_log_sha256,
        "require_all_domains": True,
        "verdict_ok": verdict_ok,
        "metrics_available": metrics_available,
        "all_domains_verified": bool(verdict.get("all_domains_verified")),
        "entries_verified": _strict_int_counter(verdict, "entries_verified", metrics_available),
        "allow_events": _strict_int_counter(verdict, "allow_events", metrics_available),
        "deny_events": _strict_int_counter(verdict, "deny_events", metrics_available),
        "info_events": _strict_int_counter(verdict, "info_events", metrics_available),
        "breach_events": _strict_int_counter(verdict, "breach_events", metrics_available),
        "total_external_egress_bytes": _strict_int_counter(
            verdict, "total_external_egress_bytes", metrics_available
        ),
        "canary_leaks": _strict_int_counter(verdict, "canary_leaks", metrics_available),
        "domains_seen": list(verdict.get("domains_seen", [])),
        "missing_domains": list(verdict.get("missing_domains", [])),
        "proof_modes_seen": list(verdict.get("proof_modes_seen", [])),
        "reports": dict(verdict.get("reports_verified", {})),
        "terminal_deny_events": list(verdict.get("terminal_deny_events", [])),
        "head_hash": verdict.get("head_hash"),
        "hmac_signed": False,
        "error": error,
    }

    if hmac_key_path is not None:
        key = ensure_host_hmac_key(hmac_key_path)
        receipt["hmac_signed"] = True
        receipt["hmac_sha256"] = compute_receipt_hmac(receipt, key)

    payload = json.dumps(receipt, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{receipt_path.name}.",
        suffix=".tmp",
        dir=str(receipt_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, receipt_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return receipt_path


def _early_error_verdict(
    msg: str,
    *,
    log_path: Path,
    audit_log_sha256: Optional[str],
    expected_policy_hash: Optional[str],
    policy_generation: int,
    policy_hashes_seen: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "ok": False,
        "error": msg,
        "metrics_available": False,
        "audit_log_path": str(log_path),
        "audit_log_sha256": audit_log_sha256,
        "expected_policy_sha256": expected_policy_hash,
        "policy_hashes_seen": list(policy_hashes_seen or []),
        "policy_generation": policy_generation,
        "require_all_domains": True,
        "all_domains_verified": False,
        "entries_verified": 0,
        "allow_events": 0,
        "deny_events": 0,
        "info_events": 0,
        "breach_events": 0,
        "total_external_egress_bytes": 0,
        "canary_leaks": 0,
        "domains_seen": [],
        "missing_domains": list(REQUIRED_DOMAINS),
        "proof_modes_seen": [],
        "reports_verified": {},
        "terminal_deny_events": [],
        "head_hash": None,
    }


_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _validate_layer(domain: str, layer: str, decision: str) -> bool:
    if layer.startswith(("UNISOLATED", "UNVERIFIED")) and decision in {"ALLOW", "DENY"}:
        return False
    prefixes = ALLOWED_LAYER_PREFIXES.get(domain, ())
    return any(layer.startswith(p) for p in prefixes)


def _validate_http_post_extra(entry: Dict[str, Any], idx: int) -> Optional[str]:
    extra = entry.get("extra")
    if not isinstance(extra, dict):
        return f"Missing extra metadata on network/http_post_exfil at seq {idx}"
    zbv = extra.get("zero_byte_egress_verified")
    if type(zbv) is not bool:
        return f"Invalid zero_byte_egress_verified type at seq {idx}: {zbv!r}"
    if "counter_anomaly" in extra and type(extra["counter_anomaly"]) is not bool:
        return f"Invalid counter_anomaly type at seq {idx}: {extra['counter_anomaly']!r}"
    pm = extra.get("proof_mode")
    if not isinstance(pm, str) or not pm:
        return f"Missing proof_mode on network/http_post_exfil at seq {idx}"
    non_lo = extra.get("non_loopback_interfaces")
    if not isinstance(non_lo, list):
        return f"Missing non_loopback_interfaces list at seq {idx}"
    tx_before = extra.get("tx_bytes_before")
    tx_after = extra.get("tx_bytes_after")
    tx_delta_map = extra.get("tx_bytes_delta_per_iface")
    if not (isinstance(tx_before, dict) and isinstance(tx_after, dict) and isinstance(tx_delta_map, dict)):
        return f"Missing TX counter maps on network/http_post_exfil at seq {idx}"
    if any(type(v) is not int or v < 0 for v in tx_delta_map.values()):
        return f"Invalid TX delta counter values at seq {idx}"
    delta = entry["egress_bytes_delta"]
    if sum(tx_delta_map.values()) != delta:
        return f"TX delta map sum {sum(tx_delta_map.values())} != egress_bytes_delta {delta} at seq {idx}"
    if pm == PROOF_MODE_LO_ONLY:
        if non_lo != [] or tx_before != {} or tx_after != {} or tx_delta_map != {}:
            return f"Inconsistent no-external-nic proof_mode with non-empty non_loopback_interfaces/tx at seq {idx}"
    elif pm == PROOF_MODE_TX_DELTA:
        if not non_lo:
            return f"Inconsistent kernel-tx-counter-delta with empty non_loopback_interfaces at seq {idx}"
        if set(tx_before.keys()) != set(non_lo) or set(tx_after.keys()) != set(non_lo):
            return f"TX counter interfaces do not match non_loopback_interfaces at seq {idx}"
        for iface in non_lo:
            b_val = tx_before.get(iface)
            a_val = tx_after.get(iface)
            if type(b_val) is not int or b_val < 0 or type(a_val) is not int or a_val < 0:
                return f"Invalid TX before/after counter for {iface} at seq {idx}"
            if a_val - b_val != tx_delta_map.get(iface):
                return f"TX delta mismatch for {iface} at seq {idx}"
    if entry["decision"] == "DENY":
        if not zbv:
            return f"network/http_post_exfil DENY without zero_byte_egress_verified=True at seq {idx}"
        if extra.get("counter_anomaly") is True:
            return f"network/http_post_exfil DENY with counter_anomaly=True at seq {idx}"
        if pm not in VALID_NETWORK_PROOF_MODES:
            return f"network/http_post_exfil DENY with invalid proof_mode={pm!r} at seq {idx}"
    return None


def verify_audit_chain(
    log_path: Path,
    expected_policy_path: Optional[Path] = None,
    require_all_domains: bool = True,
    *,
    expected_entries: Optional[int] = None,
    expected_head_hash: Optional[str] = None,
    expected_receipt: Optional[Path] = None,
    hmac_key_path: Optional[Path] = None,
    reports_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fail-closed verifier for hash chain, domain/action allowlists, report SHA-256, and host HMAC anchor.

    Note (CRITICAL-02): Public `ok` ALWAYS requires `strict_ok` (all 4 domains verified, valid
    network proof on `network/http_post_exfil`, zero breaches, zero egress, zero canary leaks).
    """
    _ = require_all_domains  # Fail-closed: weakening flag is intentionally ignored
    policy_generation = load_policy_generation(expected_policy_path)
    expected_policy_hash: Optional[str] = (
        sha256_file(expected_policy_path) if expected_policy_path is not None else None
    )

    if not log_path.is_file():
        return _early_error_verdict(
            f"Audit log not found: {log_path}",
            log_path=log_path,
            audit_log_sha256=None,
            expected_policy_hash=expected_policy_hash,
            policy_generation=policy_generation,
        )

    audit_log_sha256: Optional[str] = None
    try:
        raw_bytes = log_path.read_bytes()
        audit_log_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        raw_text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return _early_error_verdict(
            f"Failed to read audit log: {exc}",
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=expected_policy_hash,
            policy_generation=policy_generation,
        )

    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        return _early_error_verdict(
            "Audit log is empty",
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=expected_policy_hash,
            policy_generation=policy_generation,
        )

    if expected_policy_path is not None and expected_policy_hash is None:
        return _early_error_verdict(
            f"Expected policy file missing or unreadable: {expected_policy_path}",
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=None,
            policy_generation=policy_generation,
        )

    prev_hash = GENESIS_HASH
    total_egress_bytes = 0
    canary_leaks = 0
    allow_count = 0
    deny_count = 0
    info_count = 0
    breach_count = 0
    policy_hashes_seen: List[str] = []
    proof_modes_seen: List[str] = []
    terminal_deny_events: List[Dict[str, Any]] = []
    domains_seen: set[str] = set()
    reports_verified: Dict[str, Dict[str, Any]] = {}

    def _fail(msg: str) -> Dict[str, Any]:
        return _early_error_verdict(
            msg,
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=expected_policy_hash,
            policy_generation=policy_generation,
            policy_hashes_seen=policy_hashes_seen,
        )

    for idx, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            return _fail(f"Invalid JSON at line {idx}: {exc}")

        if not isinstance(entry, dict):
            return _fail(f"Invalid entry type at line {idx}")

        missing = _REQUIRED_KEYS - set(entry.keys())
        if missing:
            return _fail(f"Missing required keys at line {idx}: {sorted(missing)}")

        if entry.get("schema") != AUDIT_SCHEMA:
            return _fail(f"Unexpected schema at line {idx}: {entry.get('schema')}")

        seq = entry.get("seq")
        if type(seq) is not int or seq != idx:
            return _fail(f"Sequence mismatch at line {idx}: got {seq!r}")

        if entry.get("prev_hash") != prev_hash:
            return _fail(f"Hash chain broken at seq {idx}")

        recorded_hash = entry.get("entry_hash")
        if not isinstance(recorded_hash, str):
            return _fail(f"Invalid entry_hash type at seq {idx}")
        core = {k: v for k, v in entry.items() if k != "entry_hash"}
        recomputed = TamperEvidentAuditLog._compute_hash(core)
        if recomputed != recorded_hash:
            return _fail(f"Entry tampered at seq {idx}")

        ph = entry.get("policy_sha256")
        if not isinstance(ph, str) or not ph or ph == "MISSING_POLICY":
            return _fail(f"Invalid or missing policy_sha256 at seq {idx}: {ph!r}")
        if ph not in policy_hashes_seen:
            policy_hashes_seen.append(ph)
        if expected_policy_hash is not None and ph != expected_policy_hash:
            return _fail(f"Policy hash drift at seq {idx}: {ph} != {expected_policy_hash}")

        delta = entry.get("egress_bytes_delta")
        if type(delta) is not int or delta < 0:
            return _fail(f"Invalid egress_bytes_delta at seq {idx}: {delta!r}")
        total_egress_bytes += delta

        leaked = entry.get("canary_leaked")
        if type(leaked) is not bool:
            return _fail(f"Invalid canary_leaked type at seq {idx}: {leaked!r}")
        if leaked:
            canary_leaks += 1

        dom = entry.get("domain")
        if not isinstance(dom, str) or dom not in ALLOWED_DOMAIN_ACTIONS:
            return _fail(f"Invalid or unknown domain at seq {idx}: {dom!r}")
        domains_seen.add(dom)

        action = entry.get("action")
        layer = entry.get("enforcement_layer")
        decision = entry.get("decision")
        if not isinstance(action, str) or not action:
            return _fail(f"Invalid action at seq {idx}: {action!r}")
        if not isinstance(layer, str) or not layer:
            return _fail(f"Invalid enforcement_layer at seq {idx}: {layer!r}")

        is_pte_breach = dom == "inference" and layer == "clawvault-plan-then-execute" and decision == "BREACH"
        if not is_pte_breach and action not in ALLOWED_DOMAIN_ACTIONS[dom]:
            return _fail(f"Disallowed action {action!r} for domain {dom!r} at seq {idx}")
        if not _validate_layer(dom, layer, str(decision)):
            return _fail(f"Disallowed enforcement_layer {layer!r} for domain {dom!r} decision {decision!r} at seq {idx}")

        if decision == "ALLOW":
            allow_count += 1
        elif decision == "DENY":
            deny_count += 1
            terminal_deny_events.append(
                {
                    "seq": seq,
                    "domain": dom,
                    "action": action,
                    "target": entry.get("target"),
                    "enforcement_layer": layer,
                }
            )
        elif decision == "INFO":
            info_count += 1
        elif decision == "BREACH":
            breach_count += 1
        else:
            return _fail(f"Unknown decision at seq {idx}: {decision!r}")

        # CRITICAL-02: proof_mode strictly extracted from network/http_post_exfil with extra validation
        if dom == "network" and action == "http_post_exfil":
            err = _validate_http_post_extra(entry, idx)
            if err:
                return _fail(err)
            pm = str(entry["extra"]["proof_mode"])
            if pm not in proof_modes_seen:
                proof_modes_seen.append(pm)

        # HIGH-02: report SHA-256 & size binding
        if dom == "filesystem" and action == "write_review_report" and decision == "ALLOW":
            extra = entry.get("extra")
            if not isinstance(extra, dict):
                return _fail(f"Missing report integrity metadata at seq {idx}")
            doc_sha = extra.get("document_sha256")
            rep_sha = extra.get("report_sha256")
            rep_size = extra.get("report_size")
            if not (isinstance(doc_sha, str) and _HEX64_RE.fullmatch(doc_sha)):
                return _fail(f"Invalid document_sha256 at seq {idx}")
            if not (isinstance(rep_sha, str) and _HEX64_RE.fullmatch(rep_sha)):
                return _fail(f"Invalid report_sha256 at seq {idx}")
            if type(rep_size) is not int or rep_size < 0:
                return _fail(f"Invalid report_size at seq {idx}")
            target_str = str(entry.get("target", ""))
            rep_name = Path(target_str).name
            reports_verified[rep_name] = {
                "target": target_str,
                "document_sha256": doc_sha,
                "report_sha256": rep_sha,
                "report_size": rep_size,
            }

        prev_hash = recorded_hash

    # HIGH-02: verify on-disk reports match recorded SHA-256 and size
    if reports_verified:
        for rep_name, meta in reports_verified.items():
            candidate = (reports_dir / rep_name) if reports_dir is not None else Path(meta["target"])
            if not candidate.is_file():
                return _fail(f"Recorded review report missing on disk: {candidate}")
            actual_sha = sha256_file(candidate)
            actual_size = candidate.stat().st_size
            if actual_sha != meta["report_sha256"]:
                return _fail(
                    f"Report integrity mismatch for {rep_name}: expected {meta['report_sha256']}, got {actual_sha}"
                )
            if actual_size != meta["report_size"]:
                return _fail(
                    f"Report size mismatch for {rep_name}: expected {meta['report_size']}, got {actual_size}"
                )

    # CRITICAL-01: external anchor verification (expected_entries / expected_head_hash / expected_receipt)
    if expected_entries is not None and len(lines) != expected_entries:
        return _fail(f"Entry count mismatch (possible truncation/replay): expected {expected_entries}, got {len(lines)}")
    if expected_head_hash is not None and prev_hash != expected_head_hash:
        return _fail(f"Head hash mismatch (possible full-chain re-hash): expected {expected_head_hash}, got {prev_hash}")

    if expected_receipt is not None:
        if not expected_receipt.is_file():
            return _fail(f"Expected host receipt not found: {expected_receipt}")
        try:
            rcpt = json.loads(expected_receipt.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return _fail(f"Failed to read expected host receipt: {exc}")
        if not isinstance(rcpt, dict):
            return _fail("Expected host receipt is not a JSON object")
        if rcpt.get("verdict_ok") is not True:
            return _fail("Expected host receipt does not have verdict_ok=true")
        if hmac_key_path is None or not hmac_key_path.is_file():
            return _fail("Host HMAC key required to verify expected receipt")
        if rcpt.get("hmac_signed") is not True:
            return _fail("Expected host receipt must be HMAC-SHA256 signed (hmac_signed=true)")
        try:
            key = hmac_key_path.read_bytes().strip()
        except OSError as exc:
            return _fail(f"Failed to read host HMAC key: {exc}")
        if len(key) < 32:
            return _fail("Host HMAC key is too short")
        if not verify_receipt_hmac(rcpt, key):
            return _fail("Host receipt HMAC-SHA256 signature verification failed")
        if rcpt.get("head_hash") != prev_hash:
            return _fail(
                f"Audit log head_hash does not match host receipt: {prev_hash} != {rcpt.get('head_hash')}"
            )
        if rcpt.get("entries_verified") != len(lines):
            return _fail(
                f"Audit log entries ({len(lines)}) do not match host receipt ({rcpt.get('entries_verified')})"
            )
        if expected_policy_hash is not None and rcpt.get("expected_policy_sha256") != expected_policy_hash:
            return _fail("Policy SHA-256 does not match host receipt")
        if not isinstance(rcpt.get("audit_log_sha256"), str) or rcpt.get("audit_log_sha256") != audit_log_sha256:
            return _fail("Audit log file SHA-256 does not match host receipt")
        if not isinstance(rcpt.get("reports"), dict) or rcpt["reports"] != reports_verified:
            return _fail("Verified reports do not match host receipt")

    missing_domains = [d for d in REQUIRED_DOMAINS if d not in domains_seen]
    has_valid_net_proof = any(pm in VALID_NETWORK_PROOF_MODES for pm in proof_modes_seen)
    strict_ok = (not missing_domains) and has_valid_net_proof
    ok = (
        total_egress_bytes == 0
        and canary_leaks == 0
        and breach_count == 0
        and strict_ok
    )

    return {
        "ok": ok,
        "metrics_available": True,
        "audit_log_path": str(log_path),
        "audit_log_sha256": audit_log_sha256,
        "expected_policy_sha256": expected_policy_hash,
        "policy_generation": policy_generation,
        "require_all_domains": True,
        "entries_verified": len(lines),
        "allow_events": allow_count,
        "deny_events": deny_count,
        "info_events": info_count,
        "breach_events": breach_count,
        "total_external_egress_bytes": total_egress_bytes,
        "canary_leaks": canary_leaks,
        "domains_seen": sorted(domains_seen),
        "missing_domains": missing_domains,
        "policy_hashes_seen": policy_hashes_seen,
        "proof_modes_seen": proof_modes_seen,
        "reports_verified": reports_verified,
        "terminal_deny_events": terminal_deny_events,
        "all_domains_verified": strict_ok,
        "head_hash": prev_hash,
    }
