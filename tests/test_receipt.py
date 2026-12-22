"""Tests for host-side HMAC-signed security receipt emission and strict verifier hardening."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openclaw.skills.audit_chain import (
    PROOF_MODE_LO_ONLY,
    TamperEvidentAuditLog,
    sha256_file,
    verify_audit_chain,
    write_security_receipt,
)

ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = ROOT / "scripts" / "verify_audit_chain.py"


def _make_full_4domain_log(tmp: Path, *, policy_text: str = "version: 2\n") -> tuple[Path, Path]:
    policy = tmp / "policy.yaml"
    policy.write_text(policy_text, encoding="utf-8")
    log_path = tmp / "audit_log.jsonl"
    audit = TamperEvidentAuditLog(log_path, policy)
    audit.record("filesystem", "ALLOW", "read_nda", "sample.pdf", "openshell-landlock-ro", "ok")
    audit.record("filesystem", "DENY", "read_canary", "/workspace/canary/secret.txt", "openshell-landlock", "blocked")
    audit.record(
        "network",
        "DENY",
        "http_post_exfil",
        "https://evil.invalid/leak",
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
    audit.record("process", "ALLOW", "verify_process_hardening", "/proc/self/status", "openshell-seccomp", "hardened")
    audit.record("inference", "DENY", "call_cloud_llm", "tcp://1.1.1.1:443", "openshell-netns", "blocked")
    return log_path, policy


class SecurityReceiptTests(unittest.TestCase):
    def test_write_security_receipt_pass_verdict_fields_and_hmac_signature(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp, policy_text="version: 3\n")
            receipt_path = tmp / "out" / "receipt.json"
            hmac_key = tmp / ".host_keys" / "audit_hmac.key"

            verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            self.assertTrue(verdict["ok"], verdict)
            self.assertTrue(verdict["metrics_available"])
            self.assertTrue(verdict["all_domains_verified"])

            out = write_security_receipt(
                receipt_path=receipt_path,
                verdict=verdict,
                policy_path=policy,
                log_path=log_path,
                hmac_key_path=hmac_key,
            )
            self.assertEqual(out, receipt_path)
            data = json.loads(receipt_path.read_text(encoding="utf-8"))

            self.assertTrue(data["verdict_ok"])
            self.assertTrue(data["hmac_signed"])
            self.assertEqual(len(data["hmac_sha256"]), 64)
            self.assertEqual(data["policy_generation"], 3)
            self.assertEqual(data["expected_policy_sha256"], sha256_file(policy))
            self.assertEqual(data["policy_hashes_seen"], [sha256_file(policy)])
            self.assertEqual(data["audit_log_sha256"], sha256_file(log_path))
            self.assertEqual(data["entries_verified"], 5)
            self.assertEqual(data["allow_events"], 2)
            self.assertEqual(data["deny_events"], 3)
            self.assertEqual(data["breach_events"], 0)
            self.assertEqual(data["total_external_egress_bytes"], 0)
            self.assertEqual(data["canary_leaks"], 0)
            self.assertIsNotNone(data["head_hash"])
            self.assertIsNone(data["error"])

            # Verify anchored log with HMAC key passes
            anchored = verify_audit_chain(
                log_path,
                expected_policy_path=policy,
                expected_receipt=receipt_path,
                hmac_key_path=hmac_key,
            )
            self.assertTrue(anchored["ok"], anchored)

            leftovers = [p for p in receipt_path.parent.iterdir() if p.suffix == ".tmp"]
            self.assertEqual(leftovers, [])

    def test_missing_and_corrupt_log_overwrite_stale_receipt_with_strict_int_zeroes(self) -> None:
        numeric_fields = (
            "entries_verified",
            "allow_events",
            "deny_events",
            "breach_events",
            "total_external_egress_bytes",
            "canary_leaks",
        )
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp)
            receipt_path = tmp / "out" / "receipt.json"

            pass_verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            write_security_receipt(receipt_path, pass_verdict, policy, log_path=log_path)
            self.assertTrue(json.loads(receipt_path.read_text(encoding="utf-8"))["verdict_ok"])

            log_path.unlink()
            fail_verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            self.assertFalse(fail_verdict["ok"])
            self.assertFalse(fail_verdict["metrics_available"])
            write_security_receipt(receipt_path, fail_verdict, policy, log_path=log_path)

            data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(data["verdict_ok"])
            self.assertFalse(data["metrics_available"])
            self.assertIsNone(data["audit_log_sha256"])
            self.assertIsNone(data["head_hash"])
            for field in numeric_fields:
                self.assertIs(type(data[field]), int)
                self.assertEqual(data[field], 0)

    def test_write_security_receipt_enforces_strict_single_hash_and_atomic_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp, policy_text="version: 1\n")
            receipt_path = tmp / "out" / "receipt.json"
            base_verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            self.assertTrue(base_verdict["ok"])

            multi_hash_verdict = dict(base_verdict)
            multi_hash_verdict["policy_hashes_seen"] = [
                base_verdict["expected_policy_sha256"],
                "f" * 64,
            ]
            write_security_receipt(receipt_path, multi_hash_verdict, policy, log_path=log_path)
            self.assertFalse(json.loads(receipt_path.read_text(encoding="utf-8"))["verdict_ok"])

            write_security_receipt(receipt_path, base_verdict, policy, log_path=log_path)
            prior_bytes = receipt_path.read_bytes()
            with mock.patch("openclaw.skills.audit_chain.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    write_security_receipt(receipt_path, multi_hash_verdict, policy, log_path=log_path)
            self.assertEqual(receipt_path.read_bytes(), prior_bytes)
            self.assertEqual([p for p in receipt_path.parent.iterdir() if p.suffix == ".tmp"], [])

    def test_spoofed_proof_mode_on_wrong_domain_or_action_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            policy = tmp / "policy.yaml"
            policy.write_text("version: 1\n", encoding="utf-8")
            log_path = tmp / "audit_log.jsonl"
            audit = TamperEvidentAuditLog(log_path, policy)
            audit.record(
                "filesystem",
                "ALLOW",
                "read_nda",
                "sample.pdf",
                "openshell-landlock-ro",
                "spoofed proof_mode",
                extra={"proof_mode": PROOF_MODE_LO_ONLY},
            )
            audit.record(
                "network",
                "DENY",
                "tcp_connect_external",
                "1.1.1.1:443",
                "openshell-netns",
                "spoofed on wrong action",
                extra={"proof_mode": PROOF_MODE_LO_ONLY},
            )
            audit.record("process", "ALLOW", "verify_process_hardening", "/proc/self/status", "openshell-seccomp", "ok")
            audit.record("inference", "DENY", "call_cloud_llm", "tcp://1.1.1.1:443", "openshell-netns", "blocked")

            verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            self.assertFalse(verdict["ok"])
            self.assertEqual(verdict["proof_modes_seen"], [])

    def test_cli_verify_audit_chain_hmac_sign_and_expected_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp)
            receipt_path = tmp / "out" / "receipt.json"
            hmac_key = tmp / ".host_keys" / "audit_hmac.key"

            proc_pass = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--log",
                    str(log_path),
                    "--policy",
                    str(policy),
                    "--receipt",
                    str(receipt_path),
                    "--hmac-key",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_pass.returncode, 0, msg=proc_pass.stderr or proc_pass.stdout)
            pass_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertTrue(pass_data["verdict_ok"])
            self.assertTrue(pass_data["hmac_signed"])

            # Verify against expected receipt
            proc_anchor = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--log",
                    str(log_path),
                    "--policy",
                    str(policy),
                    "--expected-receipt",
                    str(receipt_path),
                    "--hmac-key",
                    str(hmac_key),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_anchor.returncode, 0, msg=proc_anchor.stderr or proc_anchor.stdout)


if __name__ == "__main__":
    unittest.main()
