"""Static & behavioral checks for setup-privilege.sh root-owned recovery invariants."""

from __future__ import annotations

import base64
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = REPO_ROOT / "setup-privilege.sh"
ELEVATE_SRC = REPO_ROOT / "backend" / "keyhole-elevate"
CORE_SRC = REPO_ROOT / "backend" / "keyhole_core"


def _make_authorized_pub(path: Path, *, include_recovery: bool = True) -> str:
    prim = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    lines = [f"{base64.b64encode(prim).decode('ascii')} primary"]
    if include_recovery:
        rec = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        lines.append(f"{base64.b64encode(rec).decode('ascii')} recovery")
    content = "\n".join(lines) + "\n"
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o644)
    return content


def _copy_core_tree(dst_core: Path) -> None:
    for src in CORE_SRC.rglob("*.py"):
        if "__pycache__" in src.parts:
            continue
        rel = src.relative_to(CORE_SRC)
        out = dst_core / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(out.parent, 0o755)
        shutil.copy2(src, out)
        os.chmod(out, 0o644)


def _setup_mock_recovery_stack(root: Path) -> dict[str, Path]:
    """Create a real v2 recovery stack owned by current uid for Bash preflight & upgrade tests."""
    bin_dir = root / "bin"
    lib_dir = root / "lib" / "keyhole"
    core_dir = lib_dir / "keyhole_core"
    etc_dir = root / "etc" / "keyhole"
    sudo_dir = root / "sudoers.d"
    for d in (bin_dir, lib_dir, core_dir, etc_dir, sudo_dir):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o755)

    elevate_dst = bin_dir / "keyhole-elevate"
    shutil.copy2(ELEVATE_SRC, elevate_dst)
    os.chmod(elevate_dst, 0o755)

    _copy_core_tree(core_dir)

    cli_dst = bin_dir / "keyhole"
    cli_dst.write_text(
        "#!/usr/bin/python3 -I\n"
        "import sys\n"
        f"sys.path.insert(0, {str(lib_dir)!r})\n"
        "from keyhole_core.cli import main\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )
    os.chmod(cli_dst, 0o755)

    auth_pub = etc_dir / "authorized.pub"
    _make_authorized_pub(auth_pub, include_recovery=True)

    sudoers_base = sudo_dir / "50-keyhole"
    sudoers_base.write_text("# valid sudoers comment\n", encoding="utf-8")
    os.chmod(sudoers_base, 0o440)

    # Stub visudo on PATH so unit tests do not require root to invoke visudo.
    stub_visudo = bin_dir / "visudo"
    stub_visudo.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    os.chmod(stub_visudo, 0o755)

    return {
        "bin_dir": bin_dir,
        "elevate_dst": elevate_dst,
        "cli_dst": cli_dst,
        "lib_dst": lib_dir,
        "etc_dir": etc_dir,
        "auth_pub": auth_pub,
        "sudoers_base": sudoers_base,
        "stub_visudo": stub_visudo,
    }


def _run_preflight_in_conditional(paths: dict[str, Path]) -> subprocess.CompletedProcess[str]:
    """Run verify_recovery_available inside `if ! ...` (which disables Bash set -e)."""
    script = (
        f'source "{SETUP_SCRIPT}"\n'
        f'ELEVATE_DST="{paths["elevate_dst"]}"\n'
        f'CLI_DST="{paths["cli_dst"]}"\n'
        f'LIB_DST="{paths["lib_dst"]}"\n'
        f'ETC_DIR="{paths["etc_dir"]}"\n'
        f'AUTH_PUB_DST="{paths["auth_pub"]}"\n'
        f'SUDOERS_BASE="{paths["sudoers_base"]}"\n'
        'if ! verify_recovery_available; then\n'
        '  echo "PREFLIGHT_BLOCKED"\n'
        '  exit 42\n'
        'fi\n'
        'echo "PREFLIGHT_PASSED"\n'
    )
    env = os.environ.copy()
    env["KEYHOLE_EXPECTED_OWNER_UID"] = str(os.getuid())
    env["PATH"] = f"{paths['bin_dir']}:{env.get('PATH', '')}"
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, check=False)


def _run_coordinated_upgrade(
    paths: dict[str, Path],
    *,
    pub_src: str = "",
    base_rule: str = "",
    elevate_src: Path = ELEVATE_SRC,
    core_src: Path = CORE_SRC,
) -> subprocess.CompletedProcess[str]:
    script = (
        f'source "{SETUP_SCRIPT}"\n'
        f'ELEVATE_SRC="{elevate_src}"\n'
        f'CORE_SRC="{core_src}"\n'
        f'ELEVATE_DST="{paths["elevate_dst"]}"\n'
        f'CLI_DST="{paths["cli_dst"]}"\n'
        f'LIB_DST="{paths["lib_dst"]}"\n'
        f'ETC_DIR="{paths["etc_dir"]}"\n'
        f'AUTH_PUB_DST="{paths["auth_pub"]}"\n'
        f'SUDOERS_BASE="{paths["sudoers_base"]}"\n'
        f'coordinated_upgrade_stack "{pub_src}" "{base_rule}"\n'
    )
    env = os.environ.copy()
    env["KEYHOLE_EXPECTED_OWNER_UID"] = str(os.getuid())
    env["PATH"] = f"{paths['bin_dir']}:{env.get('PATH', '')}"
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, check=False)


class TestSetupPrivilegeScript(unittest.TestCase):
    def test_bash_syntax_valid(self) -> None:
        proc = subprocess.run(["bash", "-n", str(SETUP_SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_system_recovery_cli_uses_isolated_root_owned_library(self) -> None:
        src = SETUP_SCRIPT.read_text(encoding="utf-8")
        # Must run under python3 -I and strictly load from root-owned $LIB_DST
        self.assertIn("#!/usr/bin/python3 -I", src)
        self.assertIn('sys.path.insert(0, "$LIB_DST")', src)
        # Must NEVER embed mutable user checkout path ($REPO_DIR/backend) into /usr/local/bin/keyhole
        self.assertNotIn('sys.path.insert(0, "$REPO_DIR/backend")', src)

    def test_strict_mode_verifies_recovery_before_modifying_sudoers(self) -> None:
        src = SETUP_SCRIPT.read_text(encoding="utf-8")
        strict_section = src.split("strict)", 1)[1]
        verify_idx = strict_section.find("verify_recovery_available")
        install_idx = strict_section.find('install_sudoers_file "$STRICT_RULE"')
        self.assertGreater(verify_idx, 0)
        self.assertGreater(install_idx, verify_idx)

    def test_preflight_passes_for_valid_stack_and_fails_closed_inside_conditional(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = _setup_mock_recovery_stack(Path(td))

            # 1. Valid v2 stack passes preflight (including live end-to-end handshake!)
            ok = _run_preflight_in_conditional(paths)
            self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
            self.assertIn("PREFLIGHT_PASSED", ok.stdout)

            # 2. Unsafe permissions (world-writable) on an early check MUST fail closed!
            os.chmod(paths["auth_pub"], 0o666)
            bad_mode = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_mode.returncode, 42, bad_mode.stdout + bad_mode.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_mode.stdout)
            os.chmod(paths["auth_pub"], 0o644)

            # 3. Missing recovery key in authorized.pub MUST fail closed!
            _make_authorized_pub(paths["auth_pub"], include_recovery=False)
            bad_key = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_key.returncode, 42, bad_key.stdout + bad_key.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_key.stdout)
            _make_authorized_pub(paths["auth_pub"], include_recovery=True)

            # 4. World-writable file nested inside LIB_DST MUST fail closed!
            nested = paths["lib_dst"] / "keyhole_core" / "crypto.py"
            os.chmod(nested, stat.S_IRUSR | stat.S_IWUSR | stat.S_IWOTH)
            bad_nested = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_nested.returncode, 42, bad_nested.stdout + bad_nested.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_nested.stdout)
            os.chmod(nested, 0o644)

            # 5. Failing visudo check MUST fail closed!
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
            bad_sudo = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_sudo.returncode, 42, bad_sudo.stdout + bad_sudo.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_sudo.stdout)
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")

            # 6. Legacy v1 verifier paired with v2 recovery library MUST fail protocol compatibility!
            orig_elevate = paths["elevate_dst"].read_bytes()
            paths["elevate_dst"].write_text(
                "#!/usr/bin/python3 -I\n"
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            os.chmod(paths["elevate_dst"], 0o755)
            bad_compat = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_compat.returncode, 42, bad_compat.stdout + bad_compat.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_compat.stdout)
            paths["elevate_dst"].write_bytes(orig_elevate)
            os.chmod(paths["elevate_dst"], 0o755)

            # 7. Failing recovery CLI (`keyhole recover --help`) MUST fail closed!
            paths["cli_dst"].write_text("#!/usr/bin/python3 -I\nimport sys\nsys.exit(1)\n", encoding="utf-8")
            bad_cli = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_cli.returncode, 42, bad_cli.stdout + bad_cli.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_cli.stdout)

    def test_coordinated_upgrade_upgrades_v1_verifier_client_and_keys_together_and_rolls_back_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = _setup_mock_recovery_stack(root)

            # Simulate an existing v1 installation (legacy verifier + legacy CLI + old keys)
            legacy_verifier = "#!/usr/bin/python3 -I\n# LEGACY_V1_VERIFIER\nimport sys\nsys.exit(2)\n"
            paths["elevate_dst"].write_text(legacy_verifier, encoding="utf-8")
            os.chmod(paths["elevate_dst"], 0o755)
            old_pub_content = paths["auth_pub"].read_text(encoding="utf-8")

            new_pub = root / "new_authorized.pub"
            new_pub_content = _make_authorized_pub(new_pub, include_recovery=True)

            # 1. Coordinated upgrade (update-keys path) upgrades verifier + client + library + keys together!
            up = _run_coordinated_upgrade(paths, pub_src=str(new_pub))
            self.assertEqual(up.returncode, 0, up.stderr + up.stdout)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), new_pub_content)
            self.assertNotIn("LEGACY_V1_VERIFIER", paths["elevate_dst"].read_text(encoding="utf-8"))
            # Live installed stack passes full verification including bound handshake
            ok_after = _run_preflight_in_conditional(paths)
            self.assertEqual(ok_after.returncode, 0, ok_after.stderr + ok_after.stdout)

            # 2. Pre-commit incompatible verifier aborts BEFORE modifying live working stack!
            bad_src = root / "bad_elevate"
            bad_src.write_text("#!/usr/bin/python3 -I\nimport sys\nsys.exit(2)\n", encoding="utf-8")
            os.chmod(bad_src, 0o755)
            pub_v3 = root / "pub_v3.pub"
            _make_authorized_pub(pub_v3, include_recovery=True)

            fail_pre = _run_coordinated_upgrade(paths, pub_src=str(pub_v3), elevate_src=bad_src)
            self.assertNotEqual(fail_pre.returncode, 0)
            # Working v2 stack + new_pub_content MUST remain untouched!
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), new_pub_content)
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # 3. Post-commit verification failure (visudo rejects during post-commit check) ROLLS BACK
            #    verifier, recovery CLI/library, AND keys back to the previous working version!
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
            fail_post = _run_coordinated_upgrade(paths, pub_src=str(pub_v3))
            self.assertNotEqual(fail_post.returncode, 0)
            self.assertIn("rolling back", fail_post.stderr.lower())
            # Keys MUST be rolled back to new_pub_content (NOT left at pub_v3)!
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), new_pub_content)
            # Restore visudo stub and confirm rolled-back stack still passes full verification!
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)
            self.assertNotEqual(old_pub_content, new_pub_content)


if __name__ == "__main__":
    unittest.main()
