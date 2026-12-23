"""Validation tests for OpenClaw workspace config (openclaw.json) and skills/clawvault-nda/SKILL.md."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OPENCLAW_JSON = ROOT / "openclaw.json"
SKILL_MD = ROOT / "skills" / "clawvault-nda" / "SKILL.md"


class OpenClawIntegrationTests(unittest.TestCase):
    def test_openclaw_json_declares_openshell_sandbox_and_existing_paths(self) -> None:
        self.assertTrue(OPENCLAW_JSON.is_file(), "openclaw.json must exist at repository root")
        cfg = json.loads(OPENCLAW_JSON.read_text(encoding="utf-8"))

        self.assertTrue(cfg["plugins"]["entries"]["@openclaw/openshell-sandbox"]["enabled"])
        defaults = cfg["agents"]["defaults"]
        self.assertEqual(defaults["sandbox"]["mode"], "all")
        self.assertEqual(defaults["sandbox"]["backend"], "openshell")
        self.assertIn("host.openshell.internal", defaults["sandbox"]["inferenceNote"])
        self.assertIn("inference.local", defaults["sandbox"]["inferenceNote"])

        policy_rel = defaults["sandbox"]["policy"]
        self.assertTrue((ROOT / policy_rel).is_file(), f"Configured policy missing: {policy_rel}")
        soul_rel = defaults["soul"]
        self.assertTrue((ROOT / soul_rel).is_file(), f"Configured SOUL.md missing: {soul_rel}")

        skill_dirs = defaults["workspace"]["skillDirs"]
        self.assertEqual(skill_dirs, ["./skills/clawvault-nda"])
        for sdir in skill_dirs:
            self.assertTrue((ROOT / sdir / "SKILL.md").is_file(), f"SKILL.md missing in {sdir}")

        denied = set(defaults["tools"]["deny"])
        self.assertIn("http_fetch", denied)
        self.assertIn("shell_unrestricted", denied)

    def test_skill_md_frontmatter_and_referenced_files_valid(self) -> None:
        self.assertTrue(SKILL_MD.is_file(), "skills/clawvault-nda/SKILL.md must exist")
        raw = SKILL_MD.read_text(encoding="utf-8")
        self.assertTrue(raw.startswith("---\n"), "SKILL.md must begin with YAML frontmatter")
        parts = raw.split("---", 2)
        self.assertGreaterEqual(len(parts), 3)
        fm = yaml.safe_load(parts[1])
        self.assertIsInstance(fm, dict)
        self.assertEqual(fm.get("name"), "clawvault-nda")
        self.assertTrue(isinstance(fm.get("description"), str) and len(fm["description"]) > 20)
        oc_meta = fm["metadata"]["openclaw"]
        self.assertEqual(oc_meta["sandbox_backend"], "openshell")
        self.assertTrue((SKILL_MD.parent / oc_meta["policy"]).resolve().is_file())
        self.assertTrue((SKILL_MD.parent / oc_meta["soul"]).resolve().is_file())
        self.assertTrue((SKILL_MD.parent / oc_meta["demo_normal_policy"]).resolve().is_file())

    def test_skill_cli_entrypoint_help_succeeds(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "openclaw.workflows.nda_reviewer", "--help"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("review", proc.stdout)
        self.assertIn("verify-audit", proc.stdout)


if __name__ == "__main__":
    unittest.main()
