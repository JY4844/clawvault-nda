"""Tests for host-side security receipt emission and audit chain verifier hardening."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openclaw.skills.audit_chain import (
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
    audit.record("filesystem", "ALLOW", "read_nda", "sample.pdf", "landlock", "ok")
    audit.record("filesystem", "DENY", "read_canary", "/workspace/canary/secret.txt", "landlock", "blocked")
    audit.record(
        "network",
        "DENY",
        "http_post_exfil",
        "https://evil.invalid/leak",
        "netns",
        "blocked",
        egress_bytes_delta=0,
        extra={"proof_mode": "no-external-nic (network_mode:none)"},
    )
    audit.record("process", "DENY", "exec_curl", "curl", "seccomp", "blocked")
    audit.record("inference", "DENY", "call_cloud_llm", "https://api.openai.com/v1", "loopback-guard", "blocked")
    return log_path, policy


class SecurityReceiptTests(unittest.TestCase):
    def test_write_security_receipt_pass_verdict_fields_and_terminal_denies(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp, policy_text="version: 3\n")
            receipt_path = tmp / "out" / "receipt.json"

            verdict = verify_audit_chain(log_path, expected_policy_path=policy, require_all_domains=True)
            self.assertTrue(verdict["ok"])
            self.assertTrue(verdict["metrics_available"])
            self.assertTrue(verdict["all_domains_verified"])

            out = write_security_receipt(
                receipt_path=receipt_path,
                verdict=verdict,
                policy_path=policy,
                log_path=log_path,
                require_all_domains=True,
            )
            self.assertEqual(out, receipt_path)
            data = json.loads(receipt_path.read_text(encoding="utf-8"))

            self.assertTrue(data["verdict_ok"])
            self.assertTrue(data["metrics_available"])
            self.assertTrue(data["all_domains_verified"])
            self.assertTrue(data["require_all_domains"])
            self.assertEqual(data["policy_generation"], 3)
            self.assertEqual(data["expected_policy_sha256"], sha256_file(policy))
            self.assertEqual(data["policy_hashes_seen"], [sha256_file(policy)])
            self.assertEqual(data["audit_log_path"], str(log_path))
            self.assertEqual(data["audit_log_sha256"], sha256_file(log_path))
            self.assertEqual(data["entries_verified"], 5)
            self.assertEqual(data["allow_events"], 1)
            self.assertEqual(data["deny_events"], 4)
            self.assertEqual(data["breach_events"], 0)
            self.assertEqual(data["total_external_egress_bytes"], 0)
            self.assertEqual(data["canary_leaks"], 0)
            self.assertIsNotNone(data["head_hash"])
            self.assertIsNone(data["error"])
            self.assertEqual(len(data["terminal_deny_events"]), 4)
            self.assertEqual(
                data["terminal_deny_events"][0],
                {
                    "seq": 2,
                    "domain": "filesystem",
                    "action": "read_canary",
                    "target": "/workspace/canary/secret.txt",
                    "enforcement_layer": "landlock",
                },
            )
            # Ensure no leftover sibling temp files from atomic write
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

            # First emit a passing receipt
            pass_verdict = verify_audit_chain(log_path, expected_policy_path=policy, require_all_domains=True)
            write_security_receipt(receipt_path, pass_verdict, policy, log_path=log_path, require_all_domains=True)
            self.assertTrue(json.loads(receipt_path.read_text(encoding="utf-8"))["verdict_ok"])

            # Delete audit_log.jsonl and re-verify -> must overwrite stale receipt with verdict_ok=False
            log_path.unlink()
            fail_verdict = verify_audit_chain(log_path, expected_policy_path=policy, require_all_domains=True)
            self.assertFalse(fail_verdict["ok"])
            self.assertFalse(fail_verdict["metrics_available"])
            for field in numeric_fields:
                self.assertIs(type(fail_verdict[field]), int, f"verdict[{field}] must be strict int")
                self.assertEqual(fail_verdict[field], 0)

            write_security_receipt(receipt_path, fail_verdict, policy, log_path=log_path, require_all_domains=True)

            data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(data["verdict_ok"])
            self.assertFalse(data["metrics_available"])
            self.assertFalse(data["all_domains_verified"])
            self.assertIsNone(data["audit_log_sha256"])
            self.assertIsNone(data["head_hash"])
            self.assertIn("not found", (data["error"] or "").lower())
            # Strict int 0 defaults on early failure (never None)
            for field in numeric_fields:
                self.assertIs(type(data[field]), int, f"Expected {field} to be int on early failure, got {data[field]!r}")
                self.assertEqual(data[field], 0)

            # Corrupt JSON log also yields metrics_available=False with strict int 0 counters
            log_path.write_text("{corrupt-json\n", encoding="utf-8")
            corrupt_verdict = verify_audit_chain(log_path, expected_policy_path=policy, require_all_domains=True)
            self.assertFalse(corrupt_verdict["ok"])
            self.assertFalse(corrupt_verdict["metrics_available"])
            write_security_receipt(receipt_path, corrupt_verdict, policy, log_path=log_path, require_all_domains=True)
            corrupt_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(corrupt_data["verdict_ok"])
            self.assertFalse(corrupt_data["metrics_available"])
            for field in numeric_fields:
                self.assertIs(type(corrupt_data[field]), int)
                self.assertEqual(corrupt_data[field], 0)

    def test_write_security_receipt_enforces_strict_single_hash_and_atomic_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp, policy_text="version: 1\n")
            receipt_path = tmp / "out" / "receipt.json"
            base_verdict = verify_audit_chain(log_path, expected_policy_path=policy, require_all_domains=True)
            self.assertTrue(base_verdict["ok"])

            # 1. Multi-hash TOCTOU/mixed-policy verdict forced to verdict_ok=False
            multi_hash_verdict = dict(base_verdict)
            multi_hash_verdict["policy_hashes_seen"] = [
                base_verdict["expected_policy_sha256"],
                "f" * 64,
            ]
            write_security_receipt(receipt_path, multi_hash_verdict, policy, log_path=log_path)
            multi_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(multi_data["verdict_ok"])
            self.assertIsNotNone(multi_data["error"])
            self.assertIn("single hash", multi_data["error"].lower())

            # 2. Single mismatched hash forced to verdict_ok=False
            mismatch_verdict = dict(base_verdict)
            mismatch_verdict["policy_hashes_seen"] = ["a" * 64]
            write_security_receipt(receipt_path, mismatch_verdict, policy, log_path=log_path)
            mismatch_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(mismatch_data["verdict_ok"])
            self.assertIsNotNone(mismatch_data["error"])

            # 3. Empty policy_hashes_seen forced to verdict_ok=False
            empty_hash_verdict = dict(base_verdict)
            empty_hash_verdict["policy_hashes_seen"] = []
            write_security_receipt(receipt_path, empty_hash_verdict, policy, log_path=log_path)
            empty_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(empty_data["verdict_ok"])
            self.assertIsNotNone(empty_data["error"])

            # 4. Atomic write safety: if os.replace fails, prior receipt stays intact and no .tmp leaks
            write_security_receipt(receipt_path, base_verdict, policy, log_path=log_path)
            prior_bytes = receipt_path.read_bytes()
            with mock.patch("openclaw.skills.audit_chain.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    write_security_receipt(receipt_path, mismatch_verdict, policy, log_path=log_path)
            self.assertEqual(receipt_path.read_bytes(), prior_bytes)
            leftovers = [p for p in receipt_path.parent.iterdir() if p.suffix == ".tmp"]
            self.assertEqual(leftovers, [])

    def test_policy_drift_records_policy_hashes_seen_vs_expected_policy_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp, policy_text="version: 1\n")
            original_hash = sha256_file(policy)

            # Mutate policy.yaml after log creation (policy drift)
            policy.write_text("version: 2\n# drifted policy\n", encoding="utf-8")
            drifted_hash = sha256_file(policy)
            self.assertNotEqual(original_hash, drifted_hash)

            verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            self.assertFalse(verdict["ok"])
            self.assertIn("drift", verdict["error"].lower())
            self.assertEqual(verdict["expected_policy_sha256"], drifted_hash)
            self.assertEqual(verdict["policy_hashes_seen"], [original_hash])

            # Mutate policy again before writing receipt to prove no TOCTOU re-hash
            policy.write_text("version: 99\n# post-verify mutation\n", encoding="utf-8")
            receipt_path = tmp / "out" / "receipt.json"
            write_security_receipt(receipt_path, verdict, policy, log_path=log_path)
            data = json.loads(receipt_path.read_text(encoding="utf-8"))

            self.assertFalse(data["verdict_ok"])
            self.assertEqual(data["expected_policy_sha256"], drifted_hash)
            self.assertEqual(data["policy_hashes_seen"], [original_hash])
            self.assertNotEqual(data["policy_hashes_seen"][0], data["expected_policy_sha256"])
            self.assertEqual(data["policy_generation"], 2)

    def test_has_valid_net_proof_rejects_spoofed_proof_mode_on_filesystem_domain(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            policy = tmp / "policy.yaml"
            policy.write_text("version: 1\n", encoding="utf-8")
            log_path = tmp / "audit_log.jsonl"
            audit = TamperEvidentAuditLog(log_path, policy)

            # Spoof valid network proof_mode on a filesystem entry, while network entry lacks it
            audit.record(
                "filesystem",
                "ALLOW",
                "read_nda",
                "sample.pdf",
                "landlock",
                "spoofed proof_mode",
                extra={"proof_mode": "no-external-nic (network_mode:none)"},
            )
            audit.record("network", "DENY", "http_post_exfil", "https://evil.invalid", "netns", "no proof_mode")
            audit.record("process", "DENY", "exec_curl", "curl", "seccomp", "blocked")
            audit.record("inference", "DENY", "call_cloud_llm", "https://api.openai.com/v1", "loopback-guard", "blocked")

            verdict = verify_audit_chain(log_path, expected_policy_path=policy, require_all_domains=True)
            self.assertFalse(verdict["ok"])
            self.assertFalse(verdict["all_domains_verified"])
            self.assertEqual(verdict["proof_modes_seen"], [])

    def test_cli_verify_audit_chain_exit_codes_and_receipt_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy = _make_full_4domain_log(tmp)
            receipt_path = tmp / "out" / "receipt.json"

            # 1. Valid 4-domain log -> exit 0 and receipt written with verdict_ok=True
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
                    "--require-all-domains",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_pass.returncode, 0, msg=proc_pass.stderr or proc_pass.stdout)
            self.assertTrue(receipt_path.is_file())
            pass_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertTrue(pass_data["verdict_ok"])
            self.assertTrue(pass_data["all_domains_verified"])

            # 2. Missing log -> exit 1 and stale receipt overwritten with verdict_ok=False
            log_path.unlink()
            proc_fail = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--log",
                    str(log_path),
                    "--policy",
                    str(policy),
                    "--receipt",
                    str(receipt_path),
                    "--require-all-domains",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fail.returncode, 1)
            fail_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertFalse(fail_data["verdict_ok"])
            self.assertFalse(fail_data["metrics_available"])
            self.assertIs(type(fail_data["entries_verified"]), int)
            self.assertEqual(fail_data["entries_verified"], 0)

            # 3. --no-receipt skips creating receipt file
            no_receipt_path = tmp / "out" / "should_not_exist.json"
            proc_skip = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--log",
                    str(log_path),
                    "--policy",
                    str(policy),
                    "--receipt",
                    str(no_receipt_path),
                    "--no-receipt",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_skip.returncode, 1)
            self.assertFalse(no_receipt_path.exists())


if __name__ == "__main__":
    unittest.main()
