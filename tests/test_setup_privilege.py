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
    etc_dir = root / "etc" / "keyhole"
    sudo_dir = root / "sudoers.d"
    for d in (bin_dir, lib_dir, etc_dir, sudo_dir):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o755)

    elevate_dst = bin_dir / "keyhole-elevate"
    cli_dst = bin_dir / "keyhole"
    auth_pub = etc_dir / "authorized.pub"
    sudoers_base = sudo_dir / "50-keyhole"
    sudoers_strict = sudo_dir / "99-keyhole-strict"
    stub_visudo = bin_dir / "visudo"
    stub_visudo.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    os.chmod(stub_visudo, 0o755)

    paths = {
        "bin_dir": bin_dir,
        "elevate_dst": elevate_dst,
        "cli_dst": cli_dst,
        "lib_dst": lib_dir,
        "etc_dir": etc_dir,
        "auth_pub": auth_pub,
        "sudoers_base": sudoers_base,
        "sudoers_strict": sudoers_strict,
        "stub_visudo": stub_visudo,
    }

    init_pub = root / "init.pub"
    _make_authorized_pub(init_pub, include_recovery=True)
    proc = _run_coordinated_upgrade(
        paths,
        pub_src=str(init_pub),
        base_rule="# valid sudoers comment",
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    return paths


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
        f'SUDOERS_STRICT="{paths["sudoers_strict"]}"\n'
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
    extra_bash_before: str = "",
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
        f'SUDOERS_STRICT="{paths["sudoers_strict"]}"\n'
        f"{extra_bash_before}\n"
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
        # Must run under python3 -IB and strictly load from active release under $LIB_DST/releases
        self.assertIn("#!/usr/bin/python3 -IB", src)
        self.assertIn('LIB_ROOT = Path("$LIB_DST")', src)
        self.assertIn("sys.path.insert(0, str(active_release))", src)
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
            active_rel = (paths["lib_dst"] / "current").resolve()

            # 1. Valid v2 release stack passes preflight (including live end-to-end handshake!)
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

            # 4. World-writable file nested inside active release MUST fail closed!
            nested = active_rel / "keyhole_core" / "crypto.py"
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

            # 6. Legacy v1 verifier inside active release paired with v2 library MUST fail compatibility!
            rel_elevate = active_rel / "keyhole-elevate"
            orig_elevate = rel_elevate.read_bytes()
            rel_elevate.write_text(
                "#!/usr/bin/python3 -I\n"
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            os.chmod(rel_elevate, 0o755)
            bad_compat = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_compat.returncode, 42, bad_compat.stdout + bad_compat.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_compat.stdout)
            rel_elevate.write_bytes(orig_elevate)
            os.chmod(rel_elevate, 0o755)

            # 7. Failing recovery CLI (`keyhole recover --help`) MUST fail closed!
            paths["cli_dst"].write_text("#!/usr/bin/python3 -I\nimport sys\nsys.exit(1)\n", encoding="utf-8")
            bad_cli = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_cli.returncode, 42, bad_cli.stdout + bad_cli.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_cli.stdout)

    def test_atomic_release_switch_preserves_dispatchers_and_legacy_strict_migration_restores_strict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = _setup_mock_recovery_stack(root)

            # 1. Steady-state upgrade switches ONLY the atomic `current` symlink — dispatchers untouched!
            orig_elevate_ino = os.stat(paths["elevate_dst"]).st_ino
            orig_cli_ino = os.stat(paths["cli_dst"]).st_ino
            orig_rel = (paths["lib_dst"] / "current").resolve()

            pub_v2 = root / "pub_v2.pub"
            pub_v2_content = _make_authorized_pub(pub_v2, include_recovery=True)
            up = _run_coordinated_upgrade(paths, pub_src=str(pub_v2))
            self.assertEqual(up.returncode, 0, up.stderr + up.stdout)
            self.assertEqual(os.stat(paths["elevate_dst"]).st_ino, orig_elevate_ino)
            self.assertEqual(os.stat(paths["cli_dst"]).st_ino, orig_cli_ino)
            new_rel = (paths["lib_dst"] / "current").resolve()
            self.assertNotEqual(new_rel, orig_rel)
            # Old superseded release was pruned ONLY after activation verified
            self.assertFalse(orig_rel.exists())
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), pub_v2_content)
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # 2. Legacy v1 installation with Strict Mode enabled migrates cleanly to dispatchers + releases
            #    and restores Strict Mode ONLY after live verification passes!
            (paths["lib_dst"] / "current").unlink()
            shutil.rmtree(paths["lib_dst"] / "releases")
            legacy_core = paths["lib_dst"] / "keyhole_core"
            legacy_core.mkdir(parents=True)
            os.chmod(legacy_core, 0o755)
            _copy_core_tree(legacy_core)
            paths["elevate_dst"].write_text("#!/usr/bin/python3 -I\n# LEGACY_V1\nimport sys\nsys.exit(2)\n", encoding="utf-8")
            os.chmod(paths["elevate_dst"], 0o755)
            paths["cli_dst"].write_text("#!/usr/bin/python3 -I\n# LEGACY_CLI\nimport sys\nsys.exit(0)\n", encoding="utf-8")
            os.chmod(paths["cli_dst"], 0o755)
            strict_content = "# strict sudoers test rule\n"
            paths["sudoers_strict"].write_text(strict_content, encoding="utf-8")
            os.chmod(paths["sudoers_strict"], 0o440)

            pub_v3 = root / "pub_v3.pub"
            pub_v3_content = _make_authorized_pub(pub_v3, include_recovery=True)
            mig = _run_coordinated_upgrade(paths, pub_src=str(pub_v3))
            self.assertEqual(mig.returncode, 0, mig.stderr + mig.stdout)
            self.assertTrue((paths["lib_dst"] / "current").is_symlink())
            self.assertFalse(legacy_core.exists())
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), pub_v3_content)
            self.assertTrue(paths["sudoers_strict"].is_file())
            self.assertEqual(paths["sudoers_strict"].read_text(encoding="utf-8"), strict_content)
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

    def test_verified_rollback_restores_prior_release_and_unverified_rollback_retains_backup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = _setup_mock_recovery_stack(root)
            lib_parent = paths["lib_dst"].parent

            prior_rel = (paths["lib_dst"] / "current").resolve()
            prior_pub = paths["auth_pub"].read_text(encoding="utf-8")
            pub_next = root / "pub_next.pub"
            _make_authorized_pub(pub_next, include_recovery=True)

            # 1. Pre-commit incompatible verifier aborts BEFORE touching live pointer or keys!
            bad_src = root / "bad_elevate"
            bad_src.write_text("#!/usr/bin/python3 -I\nimport sys\nsys.exit(2)\n", encoding="utf-8")
            os.chmod(bad_src, 0o755)
            fail_pre = _run_coordinated_upgrade(paths, pub_src=str(pub_next), elevate_src=bad_src)
            self.assertNotEqual(fail_pre.returncode, 0)
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), prior_pub)

            # 2. Post-activation failure where rollback SUCCEEDS & verifies:
            #    simulate _verify_live_post_activation failing on the new activation (call 1)
            #    and passing on the restored prior stack (call 2).
            fail_once_hook = (
                '_real_verify_live="$(declare -f _verify_live_post_activation)"\n'
                'eval "${_real_verify_live/_verify_live_post_activation/_orig_verify_live_post_activation}"\n'
                '_verify_calls=0\n'
                '_verify_live_post_activation() {\n'
                '  _verify_calls=$((_verify_calls + 1))\n'
                '  if [[ $_verify_calls -eq 1 ]]; then\n'
                '    echo "Simulated post-activation check failure" >&2\n'
                '    return 1\n'
                '  fi\n'
                '  _orig_verify_live_post_activation\n'
                '}\n'
            )
            res_verified_rb = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_next),
                extra_bash_before=fail_once_hook,
            )
            self.assertNotEqual(res_verified_rb.returncode, 0)
            self.assertIn("rollback verified", res_verified_rb.stderr.lower())
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), prior_pub)
            # Verified rollback cleaned up temporary backup & failed release
            self.assertEqual(list(lib_parent.glob(".keyhole-backup-*")), [])
            self.assertEqual(list((paths["lib_dst"] / "releases").iterdir()), [prior_rel])
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # 3. Unverified rollback (visudo fails during both post-activation AND rollback verification):
            #    MUST NOT delete the backup directory or prior release!
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
            res_unverified_rb = _run_coordinated_upgrade(paths, pub_src=str(pub_next))
            self.assertNotEqual(res_unverified_rb.returncode, 0)
            self.assertIn("retaining backup", res_unverified_rb.stderr.lower())
            # Prior release & backup MUST still exist on disk!
            retained_backups = list(lib_parent.glob(".keyhole-backup-*"))
            self.assertEqual(len(retained_backups), 1)
            self.assertTrue((retained_backups[0] / "authorized.pub").is_file())
            self.assertTrue(prior_rel.is_dir())
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), prior_pub)
            # Restore visudo stub and confirm prior stack is still fully functional!
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)


if __name__ == "__main__":
    unittest.main()
