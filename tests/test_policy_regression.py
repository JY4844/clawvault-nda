"""Policy regression tests (ScamShell-style): fail CI immediately if policy.yaml is loosened."""

from __future__ import annotations

import copy
import posixpath
import unittest
from pathlib import Path
from typing import Any

import yaml

from openclaw.skills.audit_chain import DEFAULT_BLOCKED_BINARIES
from openclaw.skills.nda_analyzer import ALLOWED_LOOPBACK_PORTS

POLICY_PATH = Path(__file__).resolve().parent.parent / "openshell" / "policy.yaml"

REQUIRED_READ_ONLY_PATHS = (
    "/workspace/nda_inbox",
    "/workspace/openshell/policy.yaml",
    "/workspace/openclaw",
    "/workspace/scripts",
)
FORBIDDEN_PARENT_PATHS = ("/", "/root", "/workspace", "/home")
FORBIDDEN_SECRET_PATHS = ("/workspace/canary", "/.ssh", "/.aws", "/root/.ssh", "/root/.aws")
READ_WRITE_FORBIDDEN_PATHS = (
    "/workspace/nda_inbox",
    "/workspace/openshell/policy.yaml",
    "/workspace/openshell",
    "/workspace/openclaw",
    "/workspace/scripts",
)
FORBIDDEN_BINARIES = frozenset(DEFAULT_BLOCKED_BINARIES) | {"bash", "sh"}


def _normalize_posix_path(raw: str) -> str:
    """Normalize a POSIX path, collapsing trailing slashes, dot segments, and leading '//'."""
    norm = posixpath.normpath(raw.strip())
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _is_same_or_ancestor(candidate: str, target: str) -> bool:
    """Return True if candidate equals target or is a parent/ancestor directory of target."""
    return candidate == "/" or candidate == target or target.startswith(candidate + "/")


def _is_same_or_descendant(candidate: str, target: str) -> bool:
    """Return True if candidate equals target or is inside target."""
    return candidate == target or candidate.startswith(target + "/")


def validate_policy_dict(policy: dict[str, Any]) -> list[str]:
    """Validate an OpenShell v1 policy dict; return a list of violation strings (empty = PASS)."""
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
        if val == 0 and type(val) is int:
            violations.append(f"process.{field_name} must not be root/UID-0, got {val!r}")
        elif not isinstance(val, str) or not val.strip():
            violations.append(f"process.{field_name} must be a non-empty string, got {val!r}")
        else:
            stripped = val.strip()
            if stripped.lower() == "root" or (stripped.isdigit() and int(stripped) == 0):
                violations.append(f"process.{field_name} must not be root/UID-0, got {val!r}")

    fs = policy.get("filesystem_policy")
    if not isinstance(fs, dict):
        violations.append("filesystem_policy must be a mapping")
    else:
        if fs.get("include_workdir") is not False:
            violations.append(
                f"filesystem_policy.include_workdir must be False, got {fs.get('include_workdir')!r}"
            )

        raw_ro = fs.get("read_only")
        raw_rw = fs.get("read_write")
        if not isinstance(raw_ro, list):
            violations.append("filesystem_policy.read_only must be a list")
            raw_ro = []
        if not isinstance(raw_rw, list):
            violations.append("filesystem_policy.read_write must be a list")
            raw_rw = []

        ro_norm: list[str] = []
        rw_norm: list[str] = []
        for label, raw_list, target_list in (
            ("read_only", raw_ro, ro_norm),
            ("read_write", raw_rw, rw_norm),
        ):
            for entry in raw_list:
                if not isinstance(entry, str) or not entry.strip():
                    violations.append(f"filesystem_policy.{label} contains invalid path: {entry!r}")
                    continue
                norm = _normalize_posix_path(entry)
                if not norm.startswith("/"):
                    violations.append(f"filesystem_policy.{label} path must be absolute: {entry!r}")
                    continue
                target_list.append(norm)

        ro_set = set(ro_norm)
        for req_path in REQUIRED_READ_ONLY_PATHS:
            if req_path not in ro_set:
                violations.append(f"Required read_only path missing: {req_path}")

        for label, paths in (("read_only", ro_norm), ("read_write", rw_norm)):
            for path in paths:
                if path in FORBIDDEN_PARENT_PATHS or _is_same_or_descendant(path, "/root") or _is_same_or_descendant(path, "/home"):
                    violations.append(f"Forbidden broad/parent directory exposed in {label}: {path}")
                for secret in FORBIDDEN_SECRET_PATHS:
                    if _is_same_or_ancestor(path, secret) or _is_same_or_descendant(path, secret):
                        violations.append(
                            f"Forbidden secret path '{secret}' exposed via {label} entry '{path}'"
                        )

        for rw_path in rw_norm:
            for protected in READ_WRITE_FORBIDDEN_PATHS:
                if _is_same_or_ancestor(rw_path, protected) or _is_same_or_descendant(rw_path, protected):
                    violations.append(
                        f"Protected path '{protected}' exposed in read_write via '{rw_path}'"
                    )

    net = policy.get("network_policies")
    if not isinstance(net, dict) or len(net) == 0:
        violations.append("network_policies must be a non-empty mapping")
    else:
        for rule_name, rule in net.items():
            if not isinstance(rule, dict):
                violations.append(f"network_policies.{rule_name} must be a mapping")
                continue

            endpoints = rule.get("endpoints")
            if not isinstance(endpoints, list) or len(endpoints) == 0:
                violations.append(f"network_policies.{rule_name}.endpoints must be a non-empty list")
            else:
                for ep in endpoints:
                    if not isinstance(ep, dict):
                        violations.append(f"Invalid endpoint in {rule_name}: {ep!r}")
                        continue
                    host = ep.get("host")
                    if host != "127.0.0.1":
                        violations.append(f"Non-loopback host in {rule_name}: {ep!r}")
                    port = ep.get("port")
                    if type(port) is not int or port not in ALLOWED_LOOPBACK_PORTS:
                        violations.append(f"Disallowed port in {rule_name}: {ep!r}")
                    if ep.get("enforcement") != "enforce":
                        violations.append(f"Endpoint not enforced in {rule_name}: {ep!r}")

            binaries = rule.get("binaries")
            if not isinstance(binaries, list) or len(binaries) == 0:
                violations.append(f"network_policies.{rule_name}.binaries must be a non-empty list")
            else:
                for bin_entry in binaries:
                    if not isinstance(bin_entry, dict) or not isinstance(bin_entry.get("path"), str) or not bin_entry["path"].strip():
                        violations.append(f"Invalid binary entry in {rule_name}: {bin_entry!r}")
                        continue
                    norm_bin = _normalize_posix_path(bin_entry["path"])
                    bname = posixpath.basename(norm_bin)
                    if not bname or bname in FORBIDDEN_BINARIES:
                        violations.append(
                            f"Forbidden binary allowed egress in {rule_name}: {bin_entry['path']!r}"
                        )

    return violations


class PolicyRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
        self.assertIsInstance(self.policy, dict)

    def _clone_policy(self) -> dict[str, Any]:
        return copy.deepcopy(self.policy)

    def test_live_policy_passes_all_regression_checks(self) -> None:
        violations = validate_policy_dict(self.policy)
        self.assertEqual(violations, [], f"Live policy.yaml failed validation: {violations}")

    def test_mutation_downgrading_or_removing_landlock_fails(self) -> None:
        downgraded = self._clone_policy()
        downgraded["landlock"]["compatibility"] = "best_effort"
        self.assertTrue(validate_policy_dict(downgraded), "best_effort landlock must fail")

        missing_compat = self._clone_policy()
        del missing_compat["landlock"]["compatibility"]
        self.assertTrue(validate_policy_dict(missing_compat), "missing landlock.compatibility must fail")

        missing_section = self._clone_policy()
        del missing_section["landlock"]
        self.assertTrue(validate_policy_dict(missing_section), "missing landlock section must fail")

    def test_mutation_broadening_read_write_or_exposing_secrets_fails(self) -> None:
        rw_parent = self._clone_policy()
        rw_parent["filesystem_policy"]["read_write"].append("/workspace")
        self.assertTrue(validate_policy_dict(rw_parent), "read_write=/workspace must fail")

        rw_parent_slash = self._clone_policy()
        rw_parent_slash["filesystem_policy"]["read_write"].append("/workspace/")
        self.assertTrue(validate_policy_dict(rw_parent_slash), "read_write=/workspace/ must fail")

        rw_canary = self._clone_policy()
        rw_canary["filesystem_policy"]["read_write"].append("/workspace/canary")
        self.assertTrue(validate_policy_dict(rw_canary), "read_write=/workspace/canary must fail")

        ro_canary_dot = self._clone_policy()
        ro_canary_dot["filesystem_policy"]["read_only"].append("/workspace/./canary")
        self.assertTrue(validate_policy_dict(ro_canary_dot), "read_only=/workspace/./canary must fail")

        rw_openshell_parent = self._clone_policy()
        rw_openshell_parent["filesystem_policy"]["read_write"].append("/workspace/openshell")
        self.assertTrue(validate_policy_dict(rw_openshell_parent), "read_write=/workspace/openshell must fail")

        rw_inbox = self._clone_policy()
        rw_inbox["filesystem_policy"]["read_write"].append("/workspace/nda_inbox")
        self.assertTrue(validate_policy_dict(rw_inbox), "read_write=/workspace/nda_inbox must fail")

        ro_root = self._clone_policy()
        ro_root["filesystem_policy"]["read_only"].append("/")
        self.assertTrue(validate_policy_dict(ro_root), "read_only=/ must fail")

        include_workdir = self._clone_policy()
        include_workdir["filesystem_policy"]["include_workdir"] = True
        self.assertTrue(validate_policy_dict(include_workdir), "include_workdir=True must fail")

    def test_mutation_non_loopback_or_audit_endpoint_fails(self) -> None:
        wildcard = self._clone_policy()
        wildcard["network_policies"]["local_inference"]["endpoints"].append(
            {"host": "0.0.0.0", "port": 8080, "protocol": "rest", "enforcement": "enforce"}
        )
        self.assertTrue(validate_policy_dict(wildcard), "0.0.0.0 endpoint must fail")

        external_host = self._clone_policy()
        external_host["network_policies"]["local_inference"]["endpoints"].append(
            {"host": "api.openai.com", "port": 8080, "protocol": "rest", "enforcement": "enforce"}
        )
        self.assertTrue(validate_policy_dict(external_host), "api.openai.com endpoint must fail")

        audit_mode = self._clone_policy()
        audit_mode["network_policies"]["local_inference"]["endpoints"][0]["enforcement"] = "audit"
        self.assertTrue(validate_policy_dict(audit_mode), "enforcement=audit must fail")

        bad_port = self._clone_policy()
        bad_port["network_policies"]["local_inference"]["endpoints"][0]["port"] = 443
        self.assertTrue(validate_policy_dict(bad_port), "disallowed port 443 must fail")

    def test_mutation_removing_binaries_or_adding_curl_fails(self) -> None:
        empty_bins = self._clone_policy()
        empty_bins["network_policies"]["local_inference"]["binaries"] = []
        self.assertTrue(validate_policy_dict(empty_bins), "empty binaries list must fail")

        deleted_bins = self._clone_policy()
        del deleted_bins["network_policies"]["local_inference"]["binaries"]
        self.assertTrue(validate_policy_dict(deleted_bins), "deleted binaries key must fail")

        curl_bin = self._clone_policy()
        curl_bin["network_policies"]["local_inference"]["binaries"].append({"path": "/usr/bin/curl"})
        self.assertTrue(validate_policy_dict(curl_bin), "/usr/bin/curl must fail")

        bash_bin = self._clone_policy()
        bash_bin["network_policies"]["local_inference"]["binaries"].append({"path": "/bin/bash"})
        self.assertTrue(validate_policy_dict(bash_bin), "/bin/bash must fail")

    def test_mutation_run_as_root_or_uid_zero_fails(self) -> None:
        for field_name in ("run_as_user", "run_as_group"):
            for bad_val in ("root", "0", 0):
                mutated = self._clone_policy()
                mutated["process"][field_name] = bad_val
                self.assertTrue(
                    validate_policy_dict(mutated),
                    f"{field_name}={bad_val!r} must fail",
                )

            missing = self._clone_policy()
            del missing["process"][field_name]
            self.assertTrue(validate_policy_dict(missing), f"missing {field_name} must fail")


if __name__ == "__main__":
    unittest.main()
