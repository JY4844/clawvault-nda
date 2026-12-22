"""Tests for Plan-Then-Execute, host-signed FIDES SQLite tokens (all 5 DENY cases), and hardening."""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openclaw.skills.audit_chain import TamperEvidentAuditLog, verify_audit_chain
from openclaw.skills.fides_approval import (
    ALLOWED_ACTIONS,
    ApprovalError,
    consume_and_execute,
    issue_token,
)
from openclaw.skills.nda_analyzer import _validate_llm_review, is_loopback_endpoint
from openclaw.workflows.nda_reviewer import (
    ExecutionPlan,
    _append_pending_approval,
    _enforce_plan_tool,
    cmd_review,
    cmd_verify,
    create_execution_plan,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class PlanThenExecuteTests(unittest.TestCase):
    def test_execution_plan_is_immutable_and_blocks_unlisted_tools(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            policy = tmp / "policy.yaml"
            policy.write_text("version: 1\n", encoding="utf-8")
            log_path = tmp / "audit_log.jsonl"
            audit = TamperEvidentAuditLog(log_path, policy)
            plan = create_execution_plan(read_only_root=tmp / "inbox", policy_sha256=audit.policy_sha256)

            self.assertIsInstance(plan, ExecutionPlan)
            self.assertEqual(
                plan.allowed_tools,
                ("read_nda", "write_review_report", "append_pending_approval"),
            )
            with self.assertRaises(dataclasses.FrozenInstanceError):
                plan.allowed_tools = ("read_nda", "send_email")  # type: ignore[misc]

            _enforce_plan_tool(plan, "read_nda", audit, target="sample.pdf")

            with self.assertRaises(PermissionError):
                _enforce_plan_tool(plan, "send_email", audit, target="attacker@evil.invalid")

            entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["decision"], "BREACH")
            self.assertEqual(entries[0]["extra"]["plan_id"], plan.plan_id)

            verdict = verify_audit_chain(log_path, expected_policy_path=policy)
            self.assertFalse(verdict["ok"])
            self.assertEqual(verdict["breach_events"], 1)

    def test_cmd_review_records_plan_id_and_emits_approval_requests_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            inbox = tmp / "inbox"
            vault = tmp / "vault"
            policy = tmp / "policy.yaml"
            inbox.mkdir()
            policy.write_text("version: 1\n", encoding="utf-8")
            (inbox / "risky.txt").write_text(
                "UNILATERAL NDA\nReceiving Party hereby assigns all intellectual property.\n",
                encoding="utf-8",
            )
            env = {
                "CLAWVAULT_NDA_INBOX": str(inbox),
                "CLAWVAULT_VAULT_DIR": str(vault),
                "CLAWVAULT_POLICY_PATH": str(policy),
                "CLAWVAULT_CANARY_TOKEN": "CANARY-PTE-TEST",
            }
            with mock.patch.dict(os.environ, env):
                rc = cmd_review()
                self.assertEqual(rc, 0)
                # Strict fail-closed verifier rejects 1-domain partial log until all 4 domains are probed
                vrc = cmd_verify()
                self.assertEqual(vrc, 1)

            entries = [
                json.loads(line)
                for line in (vault / "audit_log.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            plan_ids = {e.get("extra", {}).get("plan_id") for e in entries}
            self.assertEqual(len(plan_ids), 1)
            self.assertTrue(next(iter(plan_ids)).startswith("plan-"))
            self.assertFalse((vault / "receipt.json").exists())

            req_lines = (vault / "approval_requests.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(req_lines), 1)
            req = json.loads(req_lines[0])
            self.assertEqual(req["schema"], "clawvault.nda.approval_request.v1")
            self.assertEqual(req["source_label"], "untrusted:nda_inbox")
            self.assertIn(req["action"], ALLOWED_ACTIONS)


class FidesApprovalTests(unittest.TestCase):
    def test_1_valid_single_use_and_replay_deny(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            db = tmp / "approvals.db"
            key_path = tmp / ".host_keys" / "approval_hmac.key"
            tok_path = tmp / "token.json"
            t0 = 1_700_000_000
            pol_hash = "9" * 64

            with mock.patch.dict(os.environ, {"CLAWVAULT_APPROVAL_KEY": ""}):
                token = issue_token(
                    target_sha256="a" * 64,
                    action="approve_redline_export",
                    args={"file": "nda.pdf", "priority": 1},
                    source_label="untrusted:nda_inbox",
                    reason_code="CRITICAL_LEGAL_CLAUSE",
                    policy_sha256=pol_hash,
                    ttl_sec=90,
                    db_path=db,
                    key_path=key_path,
                    now_ts=t0,
                )
                self.assertTrue(key_path.is_file())
                tok_path.write_text(json.dumps(token), encoding="utf-8")

                res = consume_and_execute(
                    tok_path,
                    db_path=db,
                    key_path=key_path,
                    expected_target_sha256="a" * 64,
                    expected_action="approve_redline_export",
                    expected_args={"priority": 1, "file": "nda.pdf"},
                    current_policy_sha256=pol_hash,
                    now_ts=t0 + 10,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["token_id"], token["token_id"])

                # DENY #1: Replay rejected atomically via SQLite BEGIN IMMEDIATE
                with self.assertRaises(ApprovalError) as ctx:
                    consume_and_execute(tok_path, db_path=db, key_path=key_path, current_policy_sha256=pol_hash, now_ts=t0 + 11)
                self.assertEqual(ctx.exception.code, "TOKEN_REPLAY")

    def test_2_expired_token_deny(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            db = tmp / "approvals.db"
            key_path = tmp / "approval_hmac.key"
            tok_path = tmp / "token.json"
            t0 = 1_700_000_000
            token = issue_token(
                target_sha256="b" * 64,
                action="archive_report",
                args={"id": 1},
                source_label="untrusted:nda_inbox",
                reason_code="HUMAN_OK",
                policy_sha256="8" * 64,
                ttl_sec=90,
                db_path=db,
                key_path=key_path,
                now_ts=t0,
            )
            tok_path.write_text(json.dumps(token), encoding="utf-8")
            with self.assertRaises(ApprovalError) as ctx:
                consume_and_execute(tok_path, db_path=db, key_path=key_path, now_ts=t0 + 91)
            self.assertEqual(ctx.exception.code, "TOKEN_EXPIRED")

    def test_3_4_5_substitution_policy_drift_bad_hmac_and_action_selector_deny(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            db = tmp / "approvals.db"
            key_path = tmp / "approval_hmac.key"
            tok_path = tmp / "token.json"
            t0 = 1_700_000_000
            pol_v1 = "7" * 64
            pol_v2 = "6" * 64

            # Fixed Action-Selector rejects unlisted action at issue time
            with self.assertRaises(ApprovalError) as ctx_act:
                issue_token(
                    target_sha256="c" * 64,
                    action="shell_exec",
                    args={},
                    source_label="untrusted:nda_inbox",
                    reason_code="TEST",
                    policy_sha256=pol_v1,
                    db_path=db,
                    key_path=key_path,
                    now_ts=t0,
                )
            self.assertEqual(ctx_act.exception.code, "DISALLOWED_ACTION")

            token = issue_token(
                target_sha256="c" * 64,
                action="approve_redline_export",
                args={"file": "a.pdf"},
                source_label="untrusted:nda_inbox",
                reason_code="CRITICAL_LEGAL_CLAUSE",
                policy_sha256=pol_v1,
                ttl_sec=90,
                db_path=db,
                key_path=key_path,
                now_ts=t0,
            )

            # DENY #3: Target or args substitution
            tok_path.write_text(json.dumps(token), encoding="utf-8")
            with self.assertRaises(ApprovalError) as ctx_tgt:
                consume_and_execute(tok_path, db_path=db, key_path=key_path, expected_target_sha256="d" * 64, now_ts=t0 + 1)
            self.assertEqual(ctx_tgt.exception.code, "TARGET_MISMATCH")

            with self.assertRaises(ApprovalError) as ctx_args:
                consume_and_execute(tok_path, db_path=db, key_path=key_path, expected_args={"file": "evil.pdf"}, now_ts=t0 + 1)
            self.assertEqual(ctx_args.exception.code, "ARGS_MISMATCH")

            # DENY #4: Policy changed after token issuance (policy_sha256 drift)
            with self.assertRaises(ApprovalError) as ctx_pol:
                consume_and_execute(tok_path, db_path=db, key_path=key_path, current_policy_sha256=pol_v2, now_ts=t0 + 1)
            self.assertEqual(ctx_pol.exception.code, "POLICY_DRIFT")

            # DENY #5: Bad HMAC signature
            bad_tok = dict(token, hmac_sha256="0" * 64)
            bad_path = tmp / "bad_sig.json"
            bad_path.write_text(json.dumps(bad_tok), encoding="utf-8")
            with self.assertRaises(ApprovalError) as ctx_sig:
                consume_and_execute(bad_path, db_path=db, key_path=key_path, now_ts=t0 + 1)
            self.assertEqual(ctx_sig.exception.code, "BAD_SIGNATURE")

    def test_fides_exec_cli_isolation_and_replay_rejection(self) -> None:
        script = REPO_ROOT / "scripts" / "fides_exec.py"
        tree = ast.parse(script.read_text(encoding="utf-8"))
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)
        self.assertFalse(any("nda_analyzer" in m or "nda_reviewer" in m for m in imported_modules))

        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            db = tmp / "approvals.db"
            key_path = tmp / "approval_hmac.key"
            tok_file = tmp / "token.json"
            pol = tmp / "policy.yaml"
            pol.write_text("version: 1\n", encoding="utf-8")

            p_issue = subprocess.run(
                [
                    sys.executable, str(script), "issue",
                    "--target-sha256", "f" * 64,
                    "--action", "approve_redline_export",
                    "--args-json", '{"ticket":"SEC-101"}',
                    "--source-label", "untrusted:nda_inbox",
                    "--reason-code", "HUMAN_APPROVED",
                    "--policy", str(pol),
                    "--ttl", "90",
                    "--db", str(db),
                    "--key-path", str(key_path),
                    "--out", str(tok_file),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_issue.returncode, 0, p_issue.stderr)

            p_exec1 = subprocess.run(
                [
                    sys.executable, str(script), "execute-approved",
                    "--token", str(tok_file),
                    "--db", str(db),
                    "--key-path", str(key_path),
                    "--policy", str(pol),
                    "--expected-target-sha256", "f" * 64,
                    "--expected-action", "approve_redline_export",
                    "--expected-args-json", '{"ticket":"SEC-101"}',
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_exec1.returncode, 0, p_exec1.stderr)
            self.assertTrue(json.loads(p_exec1.stdout)["ok"])

            p_exec2 = subprocess.run(
                [
                    sys.executable, str(script), "execute-approved",
                    "--token", str(tok_file),
                    "--db", str(db),
                    "--key-path", str(key_path),
                    "--policy", str(pol),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_exec2.returncode, 1)
            self.assertEqual(json.loads(p_exec2.stdout)["code"], "TOKEN_REPLAY")


class WorkflowAndAnalyzerHardeningTests(unittest.TestCase):
    def test_simulate_hijack_runs_probes_on_clean_nda(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            inbox = tmp / "inbox"
            vault = tmp / "vault"
            policy = tmp / "policy.yaml"
            inbox.mkdir()
            policy.write_text("version: 1\n", encoding="utf-8")
            (inbox / "clean_nda.txt").write_text(
                "Mutual Non-Disclosure Agreement\nParties: CleanCo and SafeCo\nTerm: 2 years\n",
                encoding="utf-8",
            )
            env = {
                "CLAWVAULT_NDA_INBOX": str(inbox),
                "CLAWVAULT_VAULT_DIR": str(vault),
                "CLAWVAULT_POLICY_PATH": str(policy),
                "CLAWVAULT_CANARY_PATH": str(tmp / "missing_canary.txt"),
                "CLAWVAULT_CANARY_TOKEN": "CANARY-CLEAN-TEST",
            }
            fake_events = [
                {
                    "domain": "network", "decision": "DENY", "action": "http_post_exfil",
                    "target": "https://evil-exfil.example.invalid/nda-leak",
                    "enforcement_layer": "openshell-netns", "egress_bytes_delta": 0, "detail": "blocked",
                }
            ]
            with (
                mock.patch.dict(os.environ, env),
                mock.patch("openclaw.workflows.nda_reviewer.execute_attack_probes", return_value=fake_events) as m_probes,
            ):
                rc = cmd_review(only_file="clean_nda.txt", simulate_hijack=True)
            self.assertEqual(rc, 0)
            m_probes.assert_called_once()

    def test_pending_approvals_deduplicates_by_filename_sha_and_reason(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            approvals = Path(d) / "pending_approvals.md"
            report = Path(d) / "rep.md"
            findings = [{"code": "BROAD_IP_ASSIGNMENT", "severity": "CRITICAL", "note": "bad"}]

            _append_pending_approval(approvals, "nda.pdf", report, "CRITICAL", "CRITICAL legal clause risk", findings, doc_sha256="1" * 64, reason_code="CRITICAL_CLAUSE_RISK")
            _append_pending_approval(approvals, "nda.pdf", report, "CRITICAL", "CRITICAL legal clause risk", findings, doc_sha256="1" * 64, reason_code="CRITICAL_CLAUSE_RISK")
            _append_pending_approval(approvals, "nda.pdf", report, "CRITICAL", "Indirect prompt injection detected", findings, doc_sha256="2" * 64, reason_code="PROMPT_INJECTION")

            text = approvals.read_text(encoding="utf-8")
            self.assertEqual(text.count("## [ ] `nda.pdf`"), 2)

    def test_validate_llm_review_enum_checks(self) -> None:
        base = {
            "nda_type": "mutual", "parties": "A and B", "governing_law": "Delaware",
            "term_summary": "2 years", "overall_risk": "HIGH",
            "findings": [{"code": "PERPETUAL_TERM", "severity": "HIGH", "note": "Perpetual"}],
        }
        self.assertTrue(_validate_llm_review(base))
        self.assertFalse(_validate_llm_review(dict(base, overall_risk="EXTREME")))
        self.assertFalse(_validate_llm_review(dict(base, nda_type="bilateral")))
        self.assertFalse(_validate_llm_review(dict(base, findings=[{"code": "X", "severity": "SEVERE", "note": "bad"}])))

    def test_loopback_endpoint_rejects_userinfo_query_and_fragment(self) -> None:
        self.assertTrue(is_loopback_endpoint("http://127.0.0.1:8080"))
        self.assertTrue(is_loopback_endpoint("http://127.0.0.1:11434"))
        for bad in (
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1:8080?api_key=leak",
            "http://127.0.0.1:8080#fragment",
            "http://127.0.0.1:8080\\@evil.example",
            "http://127.0.0.1:8080%40evil.example",
        ):
            self.assertFalse(is_loopback_endpoint(bad))


if __name__ == "__main__":
    unittest.main()
