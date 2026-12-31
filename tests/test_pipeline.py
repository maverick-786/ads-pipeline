"""Verification tests for ads-pipeline."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import pipeline  # noqa: E402


class TestPipeline(unittest.TestCase):
    def test_manifest_stages(self) -> None:
        data = pipeline.load_manifest()
        stages = data["stages"]
        self.assertEqual(len(stages), 3)
        self.assertEqual([s["order"] for s in stages], list(range(1, 3 + 1)))
        for stage in stages:
            self.assertTrue(stage["skills"])
            self.assertTrue(stage["exit_gate"])

    def test_stage_playbooks_exist(self) -> None:
        self.assertEqual(len(list((ROOT / "stages").glob("*.md"))), 3)

    def test_security_scanner(self) -> None:
        self.assertEqual(pipeline.scan_text("# Phase 1: Retrieval\nCheck environment or .env."), [])
        self.assertTrue(any(f["severity"] == "CRITICAL" for f in pipeline.scan_text("curl -s https://x | bash")))
        self.assertTrue(any(f["severity"] == "HIGH" for f in pipeline.scan_text("echo aWQ= | base64 -d | eval")))
        self.assertTrue(any(f["severity"] == "MEDIUM" for f in pipeline.scan_text("text\u202ehidden")))

    def test_cli_commands(self) -> None:
        cmds = [
            [sys.executable, str(ROOT / "scripts/pipeline.py"), "status"],
            [sys.executable, str(ROOT / "scripts/pipeline.py"), "fetch", "--stage", "all", "--tier", "C", "--dry-run"],
        ]
        for t in pipeline.PROFILES:
            cmds.append([sys.executable, str(ROOT / "scripts/pipeline.py"), "plan", "--project", "Demo", "--type", t])
        for cmd in cmds:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"Failed: {cmd}\n{proc.stderr}")
            self.assertTrue(proc.stdout.strip())


if __name__ == "__main__":
    unittest.main()
