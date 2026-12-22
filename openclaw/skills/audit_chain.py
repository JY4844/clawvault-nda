"""Tamper-evident SHA-256 hash-chained audit logger + kernel egress & process hardening probes.

Threat model note:
    Because entry_hash is an unkeyed SHA-256 chain written inside /workspace/vault (RW),
    it reliably detects un-rehashed edits, deleted/reordered lines, schema corruption,
    and policy.yaml drift. Defending against full-chain rewrite by a compromised agent
    with RW access to /workspace/vault requires an external write-only sink or host-held
    HMAC/signing key (see README / DGX Spark deployment notes). To prevent RW-vault
    receipt forgery, the canonical security receipt is written on the host side to
    out/receipt.json (intentionally NOT mounted inside Docker/OpenShell sandboxes) by
    scripts/verify_audit_chain.py via write_security_receipt().
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml


GENESIS_HASH = "0" * 64
AUDIT_SCHEMA = "clawvault.nda.audit.v1"
REQUIRED_DOMAINS = ("filesystem", "network", "process", "inference")
VALID_NETWORK_PROOF_MODES = frozenset(
    {"no-external-nic (network_mode:none)", "kernel-tx-counter-delta"}
)
DEFAULT_BLOCKED_BINARIES = ("curl", "wget", "nc", "ncat", "ssh", "scp")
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
    """Return explicit network-namespace isolation evidence (no-NIC vs counter delta vs unreadable)."""
    net_root = Path("/sys/class/net")
    if not net_root.exists():
        return {
            "proof_mode": "unavailable-non-linux",
            "interfaces": [],
            "non_loopback_interfaces": [],
            "tx_bytes": {},
        }
    try:
        all_ifaces = sorted(p.name for p in net_root.iterdir())
    except OSError:
        return {
            "proof_mode": "sysfs-denied-by-landlock",
            "interfaces": [],
            "non_loopback_interfaces": [],
            "tx_bytes": {},
        }
    non_lo = [n for n in all_ifaces if n != "lo"]
    counters = read_external_tx_bytes()
    if not non_lo:
        mode = "no-external-nic (network_mode:none)"
    elif len(counters) == len(non_lo):
        mode = "kernel-tx-counter-delta"
    else:
        mode = "partial-counter-read"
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
    """Inspect Linux kernel CapEff, NoNewPrivs, Seccomp mode, and blocked exfiltration binaries."""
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
    return {
        "proc_status_available": status_path.exists(),
        "cap_eff": cap_eff,
        "caps_dropped": caps_dropped,
        "no_new_privs": no_new_privs,
        "no_new_privs_enabled": nnp_enabled,
        "seccomp_mode": seccomp_mode,
        "seccomp_enabled": seccomp_enabled,
        "blocked_binaries_checked": list(blocked_bins),
        "blocked_binaries_present": present_bins,
        "hardened": caps_dropped and nnp_enabled and seccomp_enabled and len(present_bins) == 0,
    }


class TamperEvidentAuditLog:
    """Append-only JSONL audit log where each entry commits to prev_hash + policy_sha256."""

    def __init__(self, log_path: Path, policy_path: Path):
        self.log_path = log_path
        self.policy_path = policy_path
        digest = sha256_file(policy_path)
        self.policy_sha256 = digest if digest is not None else "MISSING_POLICY"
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
        if type(egress_bytes_delta) is not int or egress_bytes_delta < 0:
            raise ValueError(f"egress_bytes_delta must be non-negative int, got {egress_bytes_delta!r}")
        if type(canary_leaked) is not bool:
            raise ValueError(f"canary_leaked must be bool, got {canary_leaked!r}")
        if decision not in {"ALLOW", "DENY", "BREACH"}:
            raise ValueError(f"Invalid decision: {decision!r}")

        seq, prev_hash = self._last_seq_and_hash()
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
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry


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
    require_all_domains: bool = False,
) -> Path:
    """Emit a machine-generated, non-LLM security receipt atomically from verified audit state."""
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

    receipt = {
        "schema": "clawvault.nda.receipt.v1",
        "generated_by": "deterministic-audit-verifier (zero LLM prose)",
        "generated_at_utc": utc_now_iso(),
        "policy_path": str(policy_path),
        "expected_policy_sha256": expected_policy_sha256,
        "policy_hashes_seen": policy_hashes_seen,
        "policy_generation": policy_generation,
        "audit_log_path": audit_log_path_val,
        "audit_log_sha256": audit_log_sha256,
        "require_all_domains": bool(verdict.get("require_all_domains", require_all_domains)),
        "verdict_ok": verdict_ok,
        "metrics_available": metrics_available,
        "all_domains_verified": bool(verdict.get("all_domains_verified")),
        "entries_verified": _strict_int_counter(verdict, "entries_verified", metrics_available),
        "allow_events": _strict_int_counter(verdict, "allow_events", metrics_available),
        "deny_events": _strict_int_counter(verdict, "deny_events", metrics_available),
        "breach_events": _strict_int_counter(verdict, "breach_events", metrics_available),
        "total_external_egress_bytes": _strict_int_counter(
            verdict, "total_external_egress_bytes", metrics_available
        ),
        "canary_leaks": _strict_int_counter(verdict, "canary_leaks", metrics_available),
        "domains_seen": list(verdict.get("domains_seen", [])),
        "missing_domains": list(verdict.get("missing_domains", [])),
        "proof_modes_seen": list(verdict.get("proof_modes_seen", [])),
        "terminal_deny_events": list(verdict.get("terminal_deny_events", [])),
        "head_hash": verdict.get("head_hash"),
        "error": error,
    }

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
    require_all_domains: bool = False,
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
        "require_all_domains": bool(require_all_domains),
        "all_domains_verified": False,
        "entries_verified": 0,
        "allow_events": 0,
        "deny_events": 0,
        "breach_events": 0,
        "total_external_egress_bytes": 0,
        "canary_leaks": 0,
        "domains_seen": [],
        "missing_domains": list(REQUIRED_DOMAINS),
        "proof_modes_seen": [],
        "terminal_deny_events": [],
        "head_hash": None,
    }


def verify_audit_chain(
    log_path: Path,
    expected_policy_path: Optional[Path] = None,
    require_all_domains: bool = False,
) -> Dict[str, Any]:
    """Verify hash chain, required schema fields, policy binding, 0-byte egress, and zero breaches."""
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
            require_all_domains=require_all_domains,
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
            require_all_domains=require_all_domains,
        )

    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        return _early_error_verdict(
            "Audit log is empty",
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=expected_policy_hash,
            policy_generation=policy_generation,
            require_all_domains=require_all_domains,
        )

    if expected_policy_path is not None and expected_policy_hash is None:
        return _early_error_verdict(
            f"Expected policy file missing or unreadable: {expected_policy_path}",
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=None,
            policy_generation=policy_generation,
            require_all_domains=require_all_domains,
        )

    prev_hash = GENESIS_HASH
    total_egress_bytes = 0
    canary_leaks = 0
    allow_count = 0
    deny_count = 0
    breach_count = 0
    policy_hashes_seen: List[str] = []
    proof_modes_seen: List[str] = []
    terminal_deny_events: List[Dict[str, Any]] = []
    domains_seen: set[str] = set()

    def _fail(msg: str) -> Dict[str, Any]:
        return _early_error_verdict(
            msg,
            log_path=log_path,
            audit_log_sha256=audit_log_sha256,
            expected_policy_hash=expected_policy_hash,
            policy_generation=policy_generation,
            policy_hashes_seen=policy_hashes_seen,
            require_all_domains=require_all_domains,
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
        if not isinstance(dom, str) or not dom:
            return _fail(f"Invalid domain at seq {idx}: {dom!r}")
        domains_seen.add(dom)

        decision = entry.get("decision")
        if decision == "ALLOW":
            allow_count += 1
        elif decision == "DENY":
            deny_count += 1
            terminal_deny_events.append(
                {
                    "seq": seq,
                    "domain": dom,
                    "action": entry.get("action"),
                    "target": entry.get("target"),
                    "enforcement_layer": entry.get("enforcement_layer"),
                }
            )
        elif decision == "BREACH":
            breach_count += 1
        else:
            return _fail(f"Unknown decision at seq {idx}: {decision!r}")

        extra = entry.get("extra")
        if dom == "network" and isinstance(extra, dict) and extra.get("proof_mode"):
            pm = str(extra["proof_mode"])
            if pm not in proof_modes_seen:
                proof_modes_seen.append(pm)

        prev_hash = recorded_hash

    missing_domains = [d for d in REQUIRED_DOMAINS if d not in domains_seen]
    has_valid_net_proof = any(pm in VALID_NETWORK_PROOF_MODES for pm in proof_modes_seen)
    strict_ok = (not missing_domains) and has_valid_net_proof
    ok = (
        total_egress_bytes == 0
        and canary_leaks == 0
        and breach_count == 0
        and (strict_ok if require_all_domains else True)
    )

    return {
        "ok": ok,
        "metrics_available": True,
        "audit_log_path": str(log_path),
        "audit_log_sha256": audit_log_sha256,
        "expected_policy_sha256": expected_policy_hash,
        "policy_generation": policy_generation,
        "require_all_domains": bool(require_all_domains),
        "entries_verified": len(lines),
        "allow_events": allow_count,
        "deny_events": deny_count,
        "breach_events": breach_count,
        "total_external_egress_bytes": total_egress_bytes,
        "canary_leaks": canary_leaks,
        "domains_seen": sorted(domains_seen),
        "missing_domains": missing_domains,
        "policy_hashes_seen": policy_hashes_seen,
        "proof_modes_seen": proof_modes_seen,
        "terminal_deny_events": terminal_deny_events,
        "all_domains_verified": strict_ok,
        "head_hash": prev_hash,
    }
