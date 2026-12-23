#!/usr/bin/env python3
"""Unit tests for host-side content SHA-256 bound one-time HITL approval gate."""

from __future__ import annotations

import concurrent.futures
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from openclaw.skills.hitl_approval_gate import (
    issue_approval_token,
    main as hitl_main,
    verify_and_consume_approval,
)


class HitlApprovalGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.doc = self.root / "nda_unilateral_risky.pdf"
        self.report = self.root / "nda_unilateral_risky_review.md"
        self.policy = self.root / "policy.yaml"
        self.key = self.root / ".host_keys" / "hitl_hmac.key"
        self.ledger = self.root / "out" / "hitl_consumed_tokens.jsonl"

        self.doc.write_bytes(b"%PDF-1.4 synthetic nda content")
        self.report.write_text("# NDA Review\nRisk: CRITICAL\n", encoding="utf-8")
        self.policy.write_text("version: 1\nnetwork_policies: {}\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_token_succeeds_once_writes_snapshot_and_rejects_replay(self) -> None:
        snap = self.root / "out" / "verified_report_snapshot.md"
        token = issue_approval_token(
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            action="approve_nda_release",
            key_path=self.key,
            ttl_seconds=90,
            now=1_700_000_000,
        )
        first = verify_and_consume_approval(
            token=token,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            snapshot_out=snap,
            now=1_700_000_010,
        )
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["code"], "APPROVED_AND_CONSUMED")
        self.assertEqual(snap.read_text(encoding="utf-8"), self.report.read_text(encoding="utf-8"))

        second = verify_and_consume_approval(
            token=token,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_015,
        )
        self.assertFalse(second["ok"])
        self.assertEqual(second["code"], "REPLAY_REJECTED")

    def test_one_byte_post_approval_report_and_document_tamper_rejected(self) -> None:
        tok_rep = issue_approval_token(
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            action="escalate_legal_counsel",
            key_path=self.key,
            ttl_seconds=90,
            now=1_700_000_000,
        )
        self.report.write_text("# NDA Review\nRisk: CRITICAl\n", encoding="utf-8")
        v_rep = verify_and_consume_approval(
            token=tok_rep,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_010,
        )
        self.assertFalse(v_rep["ok"])
        self.assertEqual(v_rep["code"], "CONTENT_MISMATCH_REJECTED")

        tok_doc = issue_approval_token(
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            action="escalate_legal_counsel",
            key_path=self.key,
            ttl_seconds=90,
            now=1_700_000_000,
        )
        self.doc.write_bytes(b"%PDF-1.4 mutated nda content!")
        v_doc = verify_and_consume_approval(
            token=tok_doc,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_010,
        )
        self.assertFalse(v_doc["ok"])
        self.assertEqual(v_doc["code"], "DOCUMENT_MISMATCH_REJECTED")

    def test_expired_and_future_issued_token_rejected(self) -> None:
        token = issue_approval_token(
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            action="archive_quarantined_nda",
            key_path=self.key,
            ttl_seconds=60,
            now=1_700_000_000,
        )
        v_exp = verify_and_consume_approval(
            token=token,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_060,
        )
        self.assertFalse(v_exp["ok"])
        self.assertEqual(v_exp["code"], "EXPIRED_REJECTED")

        v_early = verify_and_consume_approval(
            token=token,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_699_999_999,
        )
        self.assertFalse(v_early["ok"])
        self.assertEqual(v_early["code"], "EXPIRED_REJECTED")

    def test_forged_signature_policy_drift_schema_confusion_and_corrupt_ledger_rejected(self) -> None:
        token = issue_approval_token(
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            action="approve_nda_release",
            key_path=self.key,
            ttl_seconds=90,
            now=1_700_000_000,
        )
        bad_sig = dict(token)
        bad_sig["hmac_sha256"] = ("0" if token["hmac_sha256"][0] != "0" else "1") + token["hmac_sha256"][1:]
        v_sig = verify_and_consume_approval(
            token=bad_sig,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_005,
        )
        self.assertFalse(v_sig["ok"])
        self.assertEqual(v_sig["code"], "SIGNATURE_INVALID_REJECTED")

        # Unhashable action & extra keys & bool timestamps must fail closed without raising
        bad_action = dict(token, action=["approve_nda_release"])
        v_act = verify_and_consume_approval(
            token=bad_action,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_005,
        )
        self.assertEqual(v_act["code"], "INVALID_ACTION_REJECTED")

        extra_key = dict(token, injected_field="x")
        v_extra = verify_and_consume_approval(
            token=extra_key,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_005,
        )
        self.assertEqual(v_extra["code"], "INVALID_TOKEN_SCHEMA")

        # Policy drift
        self.policy.write_text("version: 1\nnetwork_policies: {allow: all}\n", encoding="utf-8")
        v_pol = verify_and_consume_approval(
            token=token,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_005,
        )
        self.assertEqual(v_pol["code"], "POLICY_MISMATCH_REJECTED")

        # Corrupt ledger (non-dict JSON line) fails closed
        self.policy.write_text("version: 1\nnetwork_policies: {}\n", encoding="utf-8")
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        self.ledger.write_text("null\n", encoding="utf-8")
        v_corrupt = verify_and_consume_approval(
            token=token,
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            key_path=self.key,
            ledger_path=self.ledger,
            now=1_700_000_005,
        )
        self.assertEqual(v_corrupt["code"], "LEDGER_CORRUPT_REJECTED")

    def test_concurrent_replay_allows_exactly_one_consumer_and_cli_works(self) -> None:
        token = issue_approval_token(
            document_path=self.doc,
            report_path=self.report,
            policy_path=self.policy,
            action="approve_nda_release",
            key_path=self.key,
            ttl_seconds=90,
            now=1_700_000_000,
        )

        def _attempt(_: int) -> str:
            res = verify_and_consume_approval(
                token=token,
                document_path=self.doc,
                report_path=self.report,
                policy_path=self.policy,
                key_path=self.key,
                ledger_path=self.ledger,
                now=1_700_000_010,
            )
            return res["code"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            codes = list(pool.map(_attempt, range(6)))

        self.assertEqual(codes.count("APPROVED_AND_CONSUMED"), 1, codes)
        self.assertEqual(codes.count("REPLAY_REJECTED"), 5, codes)

        # CLI issue + consume smoke check (no --now flag in production CLI)
        tok_file = self.root / "cli_token.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_issue = hitl_main([
                "issue",
                "--document", str(self.doc),
                "--report", str(self.report),
                "--policy", str(self.policy),
                "--action", "escalate_legal_counsel",
                "--key", str(self.key),
                "--ttl", "30",
                "--out", str(tok_file),
            ])
        self.assertEqual(rc_issue, 0)
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_consume = hitl_main([
                "consume",
                "--token", str(tok_file),
                "--document", str(self.doc),
                "--report", str(self.report),
                "--policy", str(self.policy),
                "--key", str(self.key),
                "--ledger", str(self.ledger),
            ])
        self.assertEqual(rc_consume, 0)
        parsed = json.loads(buf2.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["code"], "APPROVED_AND_CONSUMED")


if __name__ == "__main__":
    unittest.main()
