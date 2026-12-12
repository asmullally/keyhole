"""Static & behavioral checks for setup-privilege.sh root-owned recovery invariants."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = REPO_ROOT / "setup-privilege.sh"


class TestSetupPrivilegeScript(unittest.TestCase):
    def test_bash_syntax_valid(self) -> None:
        proc = subprocess.run(["bash", "-n", str(SETUP_SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_system_recovery_cli_uses_isolated_root_owned_library(self) -> None:
        src = SETUP_SCRIPT.read_text(encoding="utf-8")
        # Must run under python3 -I and strictly load from root-owned /usr/local/lib/keyhole
        self.assertIn("#!/usr/bin/python3 -I", src)
        self.assertIn('sys.path.insert(0, "/usr/local/lib/keyhole")', src)
        # Must NEVER embed mutable user checkout path ($REPO_DIR/backend) into /usr/local/bin/keyhole
        self.assertNotIn('sys.path.insert(0, "$REPO_DIR/backend")', src)

    def test_strict_mode_verifies_recovery_before_modifying_sudoers(self) -> None:
        src = SETUP_SCRIPT.read_text(encoding="utf-8")
        strict_section = src.split("strict)", 1)[1]
        verify_idx = strict_section.find("verify_recovery_available")
        install_idx = strict_section.find('install_sudoers_file "$STRICT_RULE"')
        self.assertGreater(verify_idx, 0)
        self.assertGreater(install_idx, verify_idx)


if __name__ == "__main__":
    unittest.main()
