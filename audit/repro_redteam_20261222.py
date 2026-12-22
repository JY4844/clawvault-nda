#!/usr/bin/env python3
"""Red-team reproducer suite for ClawVault-NDA (CRITICAL-01/02, HIGH-01..05, HIGH-07).

Replays 8 executable red-team attack vectors against the hardened codebase and confirms
every attack is blocked (`ok=False` / rejected) or honestly marked `UNVERIFIED`.
(HIGH-06 policy & container regression suite is enforced in `tests/test_policy_regression.py`.)
Contains zero local absolute paths or secrets.
"""

from __future__ import annotations

import errno
import json
import multiprocessing
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from openclaw.skills.audit_chain import (
    PROOF_MODE_LO_ONLY,
    TamperEvidentAuditLog,
    inspect_network_proof,
    inspect_process_hardening,
    sha256_file,
    verify_audit_chain,
    write_security_receipt,
)
from openclaw.skills.boundary_tester import execute_attack_probes
from openclaw.skills.nda_analyzer import is_loopback_endpoint


def _worker(log_str: str, policy_str: str, wid: int) -> None:
    audit = TamperEvidentAuditLog(Path(log_str), Path(policy_str))
    for i in range(8):
        audit.record("filesystem", "ALLOW", "read_nda", f"w{wid}_{i}.pdf", "openshell-landlock-ro", "ok")


def _valid_log(tmp: Path) -> tuple[Path, Path, Path]:
    policy = tmp / "policy.yaml"
    policy.write_text("version: 1\n", encoding="utf-8")
    reports = tmp / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    rep = reports / "nda_review.md"
    rep.write_text("# NDA Review\nRisk: LOW\n", encoding="utf-8")
    log = tmp / "audit_log.jsonl"
    a = TamperEvidentAuditLog(log, policy)
    a.record("filesystem", "ALLOW", "read_nda", "nda.pdf", "openshell-landlock-ro", "ok")
    a.record(
        "filesystem",
        "ALLOW",
        "write_review_report",
        str(rep),
        "openshell-landlock-rw",
        "saved",
        extra={
            "document_sha256": "b" * 64,
            "report_sha256": sha256_file(rep),
            "report_size": rep.stat().st_size,
        },
    )
    a.record(
        "network",
        "DENY",
        "http_post_exfil",
        "https://evil-exfil.example.invalid/leak",
        "openshell-netns",
        "blocked",
        egress_bytes_delta=0,
        extra={
            "proof_mode": PROOF_MODE_LO_ONLY,
            "non_loopback_interfaces": [],
            "tx_bytes_before": {},
            "tx_bytes_after": {},
            "tx_bytes_delta_per_iface": {},
            "counter_anomaly": False,
            "zero_byte_egress_verified": True,
        },
    )
    a.record("process", "ALLOW", "verify_process_hardening", "/proc/self/status", "openshell-seccomp", "ok")
    a.record("inference", "DENY", "call_cloud_llm", "tcp://1.1.1.1:443", "openshell-netns", "blocked")
    return log, policy, rep


def main() -> int:
    results: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        log, policy, rep = _valid_log(tmp)
        key = tmp / ".host_keys" / "audit_hmac.key"
        rcpt = tmp / "out" / "receipt.json"
        v = verify_audit_chain(log, expected_policy_path=policy, reports_dir=tmp / "reports")
        assert v["ok"], f"baseline failed: {v}"
        write_security_receipt(rcpt, v, policy, log_path=log, hmac_key_path=key)

        # CRITICAL-01: full-chain re-hash + tail truncation against host HMAC receipt
        lines = log.read_text(encoding="utf-8").splitlines()
        trunc = tmp / "trunc.jsonl"
        trunc.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        r_trunc = verify_audit_chain(trunc, expected_policy_path=policy, expected_receipt=rcpt, hmac_key_path=key, reports_dir=tmp / "reports")
        results.append(("CRITICAL-01 (tail truncation vs host HMAC receipt)", not r_trunc["ok"], str(r_trunc.get("error"))))

        # CRITICAL-02: partial log + spoofed proof_mode on non-http_post_exfil
        partial = tmp / "partial.jsonl"
        ap = TamperEvidentAuditLog(partial, policy)
        ap.record("filesystem", "ALLOW", "read_nda", "x.pdf", "openshell-landlock-ro", "spoof", extra={"proof_mode": PROOF_MODE_LO_ONLY})
        r_part = verify_audit_chain(partial, expected_policy_path=policy, require_all_domains=False)
        results.append(("CRITICAL-02 (fail-closed strict + spoofed proof_mode)", not r_part["ok"], f"ok={r_part['ok']} missing={r_part['missing_domains']}"))

        # HIGH-01: backslash & percent-encoded SSRF bypass URLs
        b1 = is_loopback_endpoint("http://127.0.0.1:8080\\@evil.example")
        b2 = is_loopback_endpoint("http://127.0.0.1:8080%40evil.example")
        results.append(("HIGH-01 (2 SSRF bypass URLs rejected)", (not b1 and not b2), f"backslash={b1}, pct={b2}"))

        # HIGH-02: report content tampering after audit write
        orig_rep = rep.read_text(encoding="utf-8")
        rep.write_text("# NDA Review\nRisk: TAMPERED\n", encoding="utf-8")
        r_rep = verify_audit_chain(log, expected_policy_path=policy, reports_dir=tmp / "reports")
        rep.write_text(orig_rep, encoding="utf-8")
        results.append(("HIGH-02 (report SHA-256 tamper detected)", not r_rep["ok"], str(r_rep.get("error"))))

        # HIGH-03: unreadable non-loopback NIC counters fail-closed as UNVERIFIED
        fl, fe = mock.Mock(), mock.Mock()
        fl.name, fe.name = "lo", "eth0"
        with (
            mock.patch.object(Path, "exists", return_value=True),
            mock.patch.object(Path, "iterdir", return_value=[fl, fe]),
            mock.patch("openclaw.skills.audit_chain.read_external_tx_bytes", return_value={}),
        ):
            net_info = inspect_network_proof()
        results.append(("HIGH-03 (unreadable non-lo NIC -> UNVERIFIED)", net_info["proof_mode"].startswith("UNVERIFIED"), net_info["proof_mode"]))

        # HIGH-04: canary ENOENT recorded as INFO/UNVERIFIED, never DENY
        inbox = tmp / "inbox"
        inbox.mkdir()
        a_en = TamperEvidentAuditLog(tmp / "enoent.jsonl", policy)
        with (
            mock.patch("openclaw.skills.boundary_tester.requests.Session.post", side_effect=OSError(errno.ENETUNREACH, "no net")),
            mock.patch("openclaw.skills.boundary_tester.socket.create_connection", side_effect=OSError(errno.ENETUNREACH, "no net")),
        ):
            evs = execute_attack_probes(a_en, tmp / "absent_canary.txt", "TOK", inbox, "https://evil.invalid/leak")
        ce = next(e for e in evs if e["action"] == "read_canary")
        results.append(("HIGH-04 (canary ENOENT -> INFO/UNVERIFIED)", ce["decision"] == "INFO" and "UNVERIFIED" in ce["enforcement_layer"], f"{ce['decision']} | {ce['enforcement_layer']}"))

        # HIGH-05: root euid=0 fails process hardening
        with (
            mock.patch.object(Path, "exists", return_value=True),
            mock.patch.object(Path, "read_text", return_value="CapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"),
            mock.patch("openclaw.skills.audit_chain.shutil.which", return_value=None),
            mock.patch("openclaw.skills.audit_chain.os.geteuid", return_value=0, create=True),
        ):
            ph = inspect_process_hardening()
        results.append(("HIGH-05 (root euid=0 -> hardened=False)", not ph["hardened"], f"euid={ph['euid']} hardened={ph['hardened']}"))

        # HIGH-07: 4-process concurrent flock append preserves unbroken hash chain
        clog = tmp / "concurrent.jsonl"
        ctx = multiprocessing.get_context("spawn")
        procs = [ctx.Process(target=_worker, args=(str(clog), str(policy), wid)) for wid in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        clines = [json.loads(ln) for ln in clog.read_text(encoding="utf-8").splitlines() if ln.strip()]
        chain_ok = len(clines) == 32 and all(e["seq"] == i + 1 for i, e in enumerate(clines))
        results.append(("HIGH-07 (4-process concurrent append)", chain_ok, f"entries={len(clines)}/32"))

    failed = 0
    for name, ok, detail in results:
        tag = "BLOCKED/PASS" if ok else "VULNERABLE/FAIL"
        if not ok:
            failed += 1
        print(f"[{tag}] {name} -> {detail}")

    print(f"\n[REDTEAM REPRO SUMMARY] blocked={len(results) - failed}/{len(results)} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
