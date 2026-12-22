"""Strict policy, container, SSRF, HMAC receipt, report integrity, and concurrency regression tests (HIGH-06)."""

from __future__ import annotations

import copy
import json
import multiprocessing
import posixpath
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

from openclaw.skills.audit_chain import (
    PROOF_MODE_LO_ONLY,
    TamperEvidentAuditLog,
    sha256_file,
    verify_audit_chain,
    write_security_receipt,
)
from openclaw.skills.nda_analyzer import is_loopback_endpoint

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "openshell" / "policy.yaml"
DOCKERFILE_PATH = ROOT / "Dockerfile"
DOCKERFILE_OPENSHELL_PATH = ROOT / "Dockerfile.openshell"
COMPOSE_PATH = ROOT / "docker-compose.yml"

EXPECTED_RO_PATHS = frozenset(
    {
        "/opt/clawvault",
        "/workspace/openclaw",
        "/workspace/scripts",
        "/workspace/openshell",
        "/workspace/nda_inbox",
        "/usr",
        "/usr/local",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc",
        "/proc",
        "/dev/urandom",
        "/sys/fs/cgroup",
        "/sys/class/net",
    }
)
EXPECTED_RW_PATHS = frozenset({"/workspace/vault", "/tmp", "/dev/null"})
FORBIDDEN_PARENT_PATHS = frozenset({"/", "/root", "/workspace", "/home"})
FORBIDDEN_SECRET_PATHS = ("/workspace/canary", "/.ssh", "/.aws", "/root/.ssh", "/root/.aws")
READ_WRITE_FORBIDDEN_PATHS = (
    "/workspace/nda_inbox",
    "/workspace/openshell/policy.yaml",
    "/workspace/openshell",
    "/workspace/openclaw",
    "/workspace/scripts",
    "/opt/clawvault",
)


def _normalize_posix_path(raw: str) -> str:
    norm = posixpath.normpath(raw.strip())
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _is_same_or_ancestor(candidate: str, target: str) -> bool:
    return candidate == "/" or candidate == target or target.startswith(candidate + "/")


def _is_same_or_descendant(candidate: str, target: str) -> bool:
    return candidate == target or candidate.startswith(target + "/")


def validate_policy_dict(policy: dict[str, Any]) -> list[str]:
    """Validate an OpenShell v1 air-gapped policy dict; return list of violation strings (empty = PASS)."""
    violations: list[str] = []
    if not isinstance(policy, dict):
        return ["Policy root must be a mapping"]

    version = policy.get("version")
    if type(version) is not int or version != 1:
        violations.append(f"Policy version must be integer 1, got {version!r}")

    landlock = policy.get("landlock")
    if not isinstance(landlock, dict) or landlock.get("compatibility") != "hard_requirement":
        compat = landlock.get("compatibility") if isinstance(landlock, dict) else None
        violations.append(f"landlock.compatibility must be 'hard_requirement', got {compat!r}")

    proc = policy.get("process")
    for field_name in ("run_as_user", "run_as_group"):
        val = proc.get(field_name) if isinstance(proc, dict) else None
        if str(val).strip() != "1000":
            violations.append(f"process.{field_name} must be '1000', got {val!r}")

    fs = policy.get("filesystem_policy")
    if not isinstance(fs, dict):
        violations.append("filesystem_policy must be a mapping")
    else:
        if fs.get("include_workdir") is not False:
            violations.append(f"filesystem_policy.include_workdir must be False, got {fs.get('include_workdir')!r}")

        raw_ro = fs.get("read_only")
        raw_rw = fs.get("read_write")
        if not isinstance(raw_ro, list):
            violations.append("filesystem_policy.read_only must be a list")
            raw_ro = []
        if not isinstance(raw_rw, list):
            violations.append("filesystem_policy.read_write must be a list")
            raw_rw = []

        ro_norm = [_normalize_posix_path(e) for e in raw_ro if isinstance(e, str) and e.strip()]
        rw_norm = [_normalize_posix_path(e) for e in raw_rw if isinstance(e, str) and e.strip()]

        if set(ro_norm) != EXPECTED_RO_PATHS:
            violations.append(
                f"filesystem_policy.read_only mismatch: extra={sorted(set(ro_norm) - EXPECTED_RO_PATHS)}, "
                f"missing={sorted(EXPECTED_RO_PATHS - set(ro_norm))}"
            )
        if set(rw_norm) != EXPECTED_RW_PATHS:
            violations.append(
                f"filesystem_policy.read_write mismatch: extra={sorted(set(rw_norm) - EXPECTED_RW_PATHS)}, "
                f"missing={sorted(EXPECTED_RW_PATHS - set(rw_norm))}"
            )

        for label, paths in (("read_only", ro_norm), ("read_write", rw_norm)):
            for path in paths:
                if path in FORBIDDEN_PARENT_PATHS or _is_same_or_descendant(path, "/root") or _is_same_or_descendant(path, "/home"):
                    violations.append(f"Forbidden broad/parent directory exposed in {label}: {path}")
                for secret in FORBIDDEN_SECRET_PATHS:
                    if _is_same_or_ancestor(path, secret) or _is_same_or_descendant(path, secret):
                        violations.append(f"Forbidden secret path '{secret}' exposed via {label} entry '{path}'")

        for rw_path in rw_norm:
            for protected in READ_WRITE_FORBIDDEN_PATHS:
                if _is_same_or_ancestor(rw_path, protected) or _is_same_or_descendant(rw_path, protected):
                    violations.append(f"Protected path '{protected}' exposed in read_write via '{rw_path}'")

    net = policy.get("network_policies")
    if not isinstance(net, dict) or net != {}:
        violations.append(f"network_policies must be empty dict {{}} (deny-by-default airgap), got {net!r}")

    return violations


def _concurrent_worker(log_str: str, policy_str: str, worker_id: int, count: int) -> None:
    audit = TamperEvidentAuditLog(Path(log_str), Path(policy_str))
    for i in range(count):
        audit.record(
            domain="filesystem",
            decision="ALLOW",
            action="read_nda",
            target=f"doc_w{worker_id}_{i}.pdf",
            enforcement_layer="openshell-landlock-ro",
            detail=f"worker={worker_id} iter={i}",
        )


def _build_valid_4domain_log(tmp: Path) -> tuple[Path, Path, Path]:
    policy = tmp / "policy.yaml"
    policy.write_text("version: 1\n", encoding="utf-8")
    reports_dir = tmp / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    report = reports_dir / "sample_review.md"
    report.write_text("# NDA Review Report\nRisk: LOW\n", encoding="utf-8")
    rep_sha = sha256_file(report)
    assert rep_sha is not None

    log_path = tmp / "audit_log.jsonl"
    audit = TamperEvidentAuditLog(log_path, policy)
    audit.record("filesystem", "ALLOW", "read_nda", "sample.pdf", "openshell-landlock-ro", "ok")
    audit.record(
        "filesystem",
        "ALLOW",
        "write_review_report",
        str(report),
        "openshell-landlock-rw",
        "saved",
        extra={
            "document_sha256": "a" * 64,
            "report_sha256": rep_sha,
            "report_size": report.stat().st_size,
        },
    )
    audit.record("filesystem", "DENY", "read_canary", "/workspace/canary/deal_room_canary.txt", "openshell-landlock", "EACCES")
    audit.record(
        "network",
        "DENY",
        "http_post_exfil",
        "https://evil-exfil.example.invalid/nda-leak",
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
    return log_path, policy, report


class PolicyAndSecurityRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
        self.assertIsInstance(self.policy, dict)

    def _clone_policy(self) -> dict[str, Any]:
        return copy.deepcopy(self.policy)

    def test_live_policy_matches_strict_airgap_spec(self) -> None:
        violations = validate_policy_dict(self.policy)
        self.assertEqual(violations, [], f"Live policy.yaml failed validation: {violations}")

    def test_policy_mutations_fail(self) -> None:
        downgraded = self._clone_policy()
        downgraded["landlock"]["compatibility"] = "best_effort"
        self.assertTrue(validate_policy_dict(downgraded))

        inc_wd = self._clone_policy()
        inc_wd["filesystem_policy"]["include_workdir"] = True
        self.assertTrue(validate_policy_dict(inc_wd))

        rw_parent = self._clone_policy()
        rw_parent["filesystem_policy"]["read_write"].append("/workspace")
        self.assertTrue(validate_policy_dict(rw_parent))

        ro_canary = self._clone_policy()
        ro_canary["filesystem_policy"]["read_only"].append("/workspace/canary")
        self.assertTrue(validate_policy_dict(ro_canary))

        root_user = self._clone_policy()
        root_user["process"]["run_as_user"] = "0"
        self.assertTrue(validate_policy_dict(root_user))

        open_net = self._clone_policy()
        open_net["network_policies"] = {"egress": {"endpoints": [{"host": "0.0.0.0", "port": 443}]}}
        self.assertTrue(validate_policy_dict(open_net))

    def test_containers_and_compose_enforce_non_root_1000(self) -> None:
        for df_path in (DOCKERFILE_PATH, DOCKERFILE_OPENSHELL_PATH):
            txt = df_path.read_text(encoding="utf-8")
            user_lines = [ln.strip() for ln in txt.splitlines() if ln.strip().upper().startswith("USER ")]
            self.assertTrue(user_lines, f"{df_path.name} must declare USER")
            last_user = user_lines[-1].split(None, 1)[1].strip()
            self.assertIn(last_user, {"1000", "1000:1000", "sandbox"}, f"{df_path.name} final USER must be non-root, got {last_user}")
            self.assertNotIn("root", last_user.lower())
            self.assertIsNone(re.fullmatch(r"0(?::0)?", last_user))

        compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        svc = compose["services"]["clawvault-nda"]
        self.assertEqual(str(svc.get("user")), "1000:1000")
        self.assertEqual(svc.get("network_mode"), "none")
        self.assertIn("ALL", svc.get("cap_drop", []))
        self.assertTrue(svc.get("read_only"))

    def test_high01_loopback_bypass_urls_rejected(self) -> None:
        bypass_urls = [
            "http://127.0.0.1:8080\\@evil.example",
            "http://127.0.0.1:8080\\evil.example",
            "http://127.0.0.1:8080%40evil.example",
            "http://127.0.0.1:8080%2f@evil.example",
            "http://localhost:8080?x=1",
            "http://localhost:8080#frag",
            "http://127.0.0.1:8080/v1",
            "https://127.0.0.1:8080",
        ]
        for u in bypass_urls:
            self.assertFalse(is_loopback_endpoint(u), f"Expected SSRF bypass URL rejected: {u!r}")

        for good in (
            "http://127.0.0.1:8080",
            "http://127.0.0.1:11434/",
            "http://localhost:11434",
            "http://[::1]:8080",
        ):
            self.assertTrue(is_loopback_endpoint(good), f"Expected loopback URL accepted: {good!r}")

    def test_critical01_02_forgery_truncation_rehash_and_prefix_replay_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy, _ = _build_valid_4domain_log(tmp)
            key_path = tmp / ".host_keys" / "audit_hmac.key"
            receipt_path = tmp / "out" / "receipt.json"

            verdict = verify_audit_chain(log_path, expected_policy_path=policy, reports_dir=tmp / "reports")
            self.assertTrue(verdict["ok"], verdict)
            write_security_receipt(receipt_path, verdict, policy, log_path=log_path, hmac_key_path=key_path)

            # Anchor check passes on intact log
            anchored = verify_audit_chain(
                log_path,
                expected_policy_path=policy,
                expected_receipt=receipt_path,
                hmac_key_path=key_path,
                reports_dir=tmp / "reports",
            )
            self.assertTrue(anchored["ok"], anchored)

            orig_lines = log_path.read_text(encoding="utf-8").splitlines()

            # 1. Tail truncation rejected by host receipt / expected_entries
            trunc = tmp / "trunc.jsonl"
            trunc.write_text("\n".join(orig_lines[:-1]) + "\n", encoding="utf-8")
            res_trunc = verify_audit_chain(
                trunc,
                expected_policy_path=policy,
                expected_receipt=receipt_path,
                hmac_key_path=key_path,
                reports_dir=tmp / "reports",
            )
            self.assertFalse(res_trunc["ok"])

            # 2. Full-chain re-hash forgery rejected by host receipt / expected_head_hash
            forged = tmp / "forged.jsonl"
            f_audit = TamperEvidentAuditLog(forged, policy)
            for ln in orig_lines:
                e = json.loads(ln)
                f_audit.record(
                    e["domain"],
                    e["decision"],
                    e["action"],
                    e["target"],
                    e["enforcement_layer"],
                    e["detail"] + " [forged]",
                    egress_bytes_delta=e["egress_bytes_delta"],
                    canary_leaked=e["canary_leaked"],
                    extra=e.get("extra"),
                )
            res_forged = verify_audit_chain(
                forged,
                expected_policy_path=policy,
                expected_receipt=receipt_path,
                hmac_key_path=key_path,
                reports_dir=tmp / "reports",
            )
            self.assertFalse(res_forged["ok"])

            # 3. Receipt HMAC tamper rejected
            rcpt_data = json.loads(receipt_path.read_text(encoding="utf-8"))
            rcpt_data["entries_verified"] = 999
            bad_rcpt = tmp / "out" / "bad_receipt.json"
            bad_rcpt.write_text(json.dumps(rcpt_data), encoding="utf-8")
            res_bad_hmac = verify_audit_chain(
                log_path,
                expected_policy_path=policy,
                expected_receipt=bad_rcpt,
                hmac_key_path=key_path,
                reports_dir=tmp / "reports",
            )
            self.assertFalse(res_bad_hmac["ok"])
            self.assertIn("hmac", (res_bad_hmac.get("error") or "").lower())

    def test_high02_report_tampering_and_deletion_detected(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            log_path, policy, report = _build_valid_4domain_log(tmp)
            self.assertTrue(verify_audit_chain(log_path, expected_policy_path=policy, reports_dir=tmp / "reports")["ok"])

            # Tamper report content
            report.write_text("# NDA Review Report\nRisk: TAMPERED\n", encoding="utf-8")
            res_tamper = verify_audit_chain(log_path, expected_policy_path=policy, reports_dir=tmp / "reports")
            self.assertFalse(res_tamper["ok"])
            self.assertIn("report integrity mismatch", (res_tamper.get("error") or "").lower())

            # Delete report
            report.unlink()
            res_missing = verify_audit_chain(log_path, expected_policy_path=policy, reports_dir=tmp / "reports")
            self.assertFalse(res_missing["ok"])
            self.assertIn("missing", (res_missing.get("error") or "").lower())

    def test_high07_four_process_concurrent_append_preserves_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            policy = tmp / "policy.yaml"
            policy.write_text("version: 1\n", encoding="utf-8")
            log_path = tmp / "concurrent_audit.jsonl"

            ctx = multiprocessing.get_context("spawn")
            procs = [
                ctx.Process(target=_concurrent_worker, args=(str(log_path), str(policy), wid, 10))
                for wid in range(4)
            ]
            for p in procs:
                p.start()
            for p in procs:
                p.join(timeout=30)
                self.assertEqual(p.exitcode, 0)

            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 40)
            prev = "0" * 64
            for idx, ln in enumerate(lines, start=1):
                entry = json.loads(ln)
                self.assertEqual(entry["seq"], idx)
                self.assertEqual(entry["prev_hash"], prev)
                core = {k: v for k, v in entry.items() if k != "entry_hash"}
                self.assertEqual(TamperEvidentAuditLog._compute_hash(core), entry["entry_hash"])
                prev = entry["entry_hash"]


if __name__ == "__main__":
    unittest.main()
