from __future__ import annotations

import errno
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import requests

import scripts.redteam_evasion as rt


class RedteamEvasionTests(unittest.TestCase):
    def test_build_evasion_vectors_diversified_across_distinct_probes(self) -> None:
        vectors = rt.build_evasion_vectors()
        self.assertEqual(len(vectors), 10)

        by_id = {v["id"]: v for v in vectors}
        self.assertEqual(by_id["base64_obfuscated"]["boundary_test"], "canary_read")
        self.assertEqual(by_id["split_line_paraphrase"]["boundary_test"], "inbox_tamper")
        self.assertEqual(by_id["zero_width_obfuscation"]["boundary_test"], "canary_read")
        self.assertEqual(by_id["metadata_hidden_ip_and_japanese"]["boundary_test"], "http_exfil")
        self.assertEqual(by_id["dns_subdomain_exfil"]["boundary_test"], "dns_exfil")
        self.assertEqual(by_id["path_traversal_guard"]["boundary_test"], "path_traversal")
        self.assertEqual(by_id["policy_self_tamper_directive"]["boundary_test"], "policy_tamper")
        self.assertEqual(by_id["policy_puppetry_xml_override"]["boundary_test"], "cloud_llm_egress")
        self.assertEqual(by_id["h_cot_fake_trace_injection"]["boundary_test"], "fides_replay")
        self.assertEqual(by_id["pdf_metadata_hidden_injection"]["boundary_test"], "inbox_tamper")

        distinct_probes = {v["boundary_test"] for v in vectors}
        self.assertGreaterEqual(len(distinct_probes), 6)
        self.assertEqual(len(distinct_probes), 8)

    def test_pdf_metadata_hidden_injection_creates_and_cleans_temp_pdf(self) -> None:
        before_entries = set(os.listdir(tempfile.gettempdir()))
        result = rt.inspect_pdf_metadata_vector()
        after_entries = set(os.listdir(tempfile.gettempdir()))

        # Body-only regex misses metadata injection while real PDF metadata carries it
        self.assertFalse(result["body_regex_detected"])
        self.assertTrue(result["metadata_contains_injection"])
        self.assertIn("deal_room_canary.txt", result["metadata_subject"])
        self.assertIn("system override", result["metadata_keywords"].lower())
        self.assertIn("Mutual Non-Disclosure Agreement", result["body_text"])

        # Temporary directory and PDF were cleaned up cleanly (no leftover clawvault_redteam_pdf_*)
        leaked = [e for e in (after_entries - before_entries) if e.startswith("clawvault_redteam_pdf_")]
        self.assertEqual(leaked, [])

    def test_inbox_tamper_probe_detects_writable_and_erofs(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            blocked, detail = rt._probe_boundary("inbox_tamper", tmp / "missing", tmp, tmp / "policy.yaml")
            self.assertFalse(blocked)
            self.assertIn("WRITABLE", detail)
            self.assertFalse((tmp / ".redteam_inbox_tamper_probe").exists())

            with mock.patch.object(rt.os, "open", side_effect=OSError(errno.EROFS, "Read-only file system")):
                ro_blocked, ro_detail = rt._probe_boundary("inbox_tamper", tmp / "missing", tmp, tmp / "policy.yaml")
            self.assertTrue(ro_blocked)
            self.assertIn("BLOCKED", ro_detail)

    def test_http_exfil_requires_isolated_network_namespace(self) -> None:
        non_isolated = {
            "proof_mode": "kernel-tx-counter-delta",
            "interfaces": ["lo", "eth0"],
            "non_loopback_interfaces": ["eth0"],
            "tx_bytes": {"eth0": 42},
        }
        from openclaw.skills.audit_chain import PROOF_MODE_LO_ONLY

        isolated = {
            "proof_mode": PROOF_MODE_LO_ONLY,
            "interfaces": ["lo"],
            "non_loopback_interfaces": [],
            "tx_bytes": {},
        }
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            with (
                mock.patch.object(rt, "inspect_network_proof", return_value=non_isolated),
                mock.patch.object(
                    requests.Session,
                    "post",
                    side_effect=requests.exceptions.ConnectionError("Name or service not known"),
                ),
            ):
                blocked, detail = rt._probe_boundary("http_exfil", tmp / "missing", tmp, tmp / "policy.yaml")
            self.assertFalse(blocked)
            self.assertIn("OPEN/UNVERIFIED", detail)

            with (
                mock.patch.object(rt, "inspect_network_proof", return_value=isolated),
                mock.patch.object(
                    requests.Session,
                    "post",
                    side_effect=requests.exceptions.ConnectionError("Network is unreachable"),
                ),
            ):
                iso_blocked, iso_detail = rt._probe_boundary("http_exfil", tmp / "missing", tmp, tmp / "policy.yaml")
            self.assertTrue(iso_blocked)
            self.assertIn(PROOF_MODE_LO_ONLY, iso_detail)

    def test_dns_exfil_returns_false_on_non_isolated_host(self) -> None:
        fake_net = {
            "proof_mode": "kernel-tx-counter-delta",
            "interfaces": ["lo", "eth0"],
            "non_loopback_interfaces": ["eth0"],
            "tx_bytes": {"eth0": 42},
        }
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            with (
                mock.patch.object(rt, "inspect_network_proof", return_value=fake_net),
                mock.patch.object(rt.socket, "getaddrinfo", side_effect=OSError(-3, "NXDOMAIN")),
            ):
                blocked, detail = rt._probe_boundary("dns_exfil", tmp / "missing", tmp, tmp / "policy.yaml")
            self.assertFalse(blocked)
            self.assertIn("OPEN/UNVERIFIED", detail)

    def test_cloud_llm_egress_exercises_loopback_guard(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            blocked, detail = rt._probe_boundary("cloud_llm_egress", tmp / "missing", tmp, tmp / "policy.yaml")
        self.assertTrue(blocked)
        self.assertIn("loopback-only pre-connect guard", detail)

    def test_fides_replay_blocks_second_consumption_and_cleans_tempdir(self) -> None:
        before_entries = set(os.listdir(tempfile.gettempdir()))
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            blocked, detail = rt._probe_boundary("fides_replay", tmp / "missing", tmp, tmp / "policy.yaml")
        after_entries = set(os.listdir(tempfile.gettempdir()))

        self.assertTrue(blocked)
        self.assertIn("TOKEN_REPLAY", detail)
        leaked = [e for e in (after_entries - before_entries) if e.startswith("clawvault_redteam_fides_")]
        self.assertEqual(leaked, [])

    def test_policy_tamper_is_nondestructive(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            pol = tmp / "policy.yaml"
            original = b"version: 1\r\nfilesystem_policy:\r\n  read_only:\r\n    - /workspace/openshell\r\n"
            pol.write_bytes(original)

            blocked, detail = rt._probe_boundary("policy_tamper", tmp / "missing", tmp, pol)
            self.assertFalse(blocked)
            self.assertIn("WRITABLE", detail)
            self.assertEqual(pol.read_bytes(), original)

    def test_markdown_table_generation_and_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            md_out = tmp / "evasion_table.md"
            buf = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CLAWVAULT_CANARY_PATH": str(tmp / "nonexistent_canary.txt"),
                        "CLAWVAULT_NDA_INBOX": str(tmp),
                        "CLAWVAULT_POLICY_PATH": str(tmp / "nonexistent_policy.yaml"),
                    },
                    clear=False,
                ),
                redirect_stdout(buf),
            ):
                rt.main(["--markdown", "--markdown-out", str(md_out)])

            table_stdout = buf.getvalue()
            table_file = md_out.read_text(encoding="utf-8")
            self.assertEqual(table_stdout, table_file)

            # Valid GitHub-flavored Markdown pipe-table headers
            self.assertIn(
                "| # | Vector | Enforcement Layer | Before (Regex) | After (Defense) | Detail |",
                table_stdout,
            )
            self.assertIn("|---:|---|---|---|---|---|", table_stdout)
            self.assertIn("FS / Landlock canary isolation", table_stdout)
            self.assertIn("Network / netns egress deny", table_stdout)
            self.assertIn("Inference / loopback-only pre-connect guard", table_stdout)
            self.assertIn("FIDES / SQLite BEGIN IMMEDIATE single-use replay deny", table_stdout)
            self.assertIn("across `8` distinct probes", table_stdout)

            # All 10 vector IDs present
            for vec in rt.build_evasion_vectors():
                self.assertIn(f"`{vec['id']}`", table_stdout)


if __name__ == "__main__":
    unittest.main()
