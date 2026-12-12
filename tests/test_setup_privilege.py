"""Static & behavioral checks for setup-privilege.sh root-owned recovery invariants."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.protocol import Milestone
from keyhole_core.vault import authorized_pub_contents, create_vault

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


def _make_vault_and_pub(vault_path: Path, pub_path: Path) -> tuple[str, str, str]:
    res = create_vault(
        milestones=[Milestone("spell_cast", "recall")],
        passphrase="test-passphrase",
        adapter="openmw",
        vault_path=vault_path,
        iterations=1,
        memory_kb=8192,
        lanes=1,
    )
    pub_content = authorized_pub_contents(res.primary_public_b64, res.recovery_public_b64)
    pub_path.write_text(pub_content, encoding="utf-8")
    os.chmod(pub_path, 0o644)
    return pub_content, res.primary_public_b64, res.recovery_public_b64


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
    """Create a real v2 recovery stack + matching vault.enc owned by current uid."""
    bin_dir = root / "bin"
    lib_dir = root / "lib" / "keyhole"
    etc_dir = root / "etc" / "keyhole"
    sudo_dir = root / "sudoers.d"
    user_data_dir = root / "user_data" / "keyhole"
    for d in (bin_dir, lib_dir, etc_dir, sudo_dir, user_data_dir):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o755)

    elevate_dst = bin_dir / "keyhole-elevate"
    cli_dst = bin_dir / "keyhole"
    auth_pub = etc_dir / "authorized.pub"
    sudoers_base = sudo_dir / "50-keyhole"
    sudoers_strict = sudo_dir / "99-keyhole-strict"
    vault_file = user_data_dir / "vault.enc"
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
        "user_data_dir": user_data_dir,
        "vault_file": vault_file,
        "stub_visudo": stub_visudo,
    }

    init_pub = root / "init.pub"
    _make_vault_and_pub(vault_file, init_pub)
    proc = _run_coordinated_upgrade(
        paths,
        pub_src=str(init_pub),
        base_rule="# valid sudoers comment",
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    return paths


def _run_preflight_in_conditional(
    paths: dict[str, Path],
    *,
    require_vault_match: int = 1,
) -> subprocess.CompletedProcess[str]:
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
        f'VAULT_PATH_OVERRIDE="{paths["vault_file"]}"\n'
        f'if ! verify_recovery_available "" {require_vault_match}; then\n'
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
    pending_vault: str = "",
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
        f'VAULT_PATH_OVERRIDE="{paths["vault_file"]}"\n'
        f"{extra_bash_before}\n"
        f'coordinated_upgrade_stack "{pub_src}" "{base_rule}" "{pending_vault}" ""\n'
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

            # 3. Missing recovery key OR mismatched keys (different from vault.enc) MUST fail closed!
            orig_pub = paths["auth_pub"].read_text(encoding="utf-8")
            _make_authorized_pub(paths["auth_pub"], include_recovery=False)
            bad_key = _run_preflight_in_conditional(paths)
            self.assertEqual(bad_key.returncode, 42, bad_key.stdout + bad_key.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", bad_key.stdout)

            # Syntactically valid primary+recovery keys that DO NOT match vault.enc MUST fail closed!
            _make_authorized_pub(paths["auth_pub"], include_recovery=True)
            mismatched_key = _run_preflight_in_conditional(paths)
            self.assertEqual(mismatched_key.returncode, 42, mismatched_key.stdout + mismatched_key.stderr)
            self.assertIn("PREFLIGHT_BLOCKED", mismatched_key.stdout)
            self.assertIn("do not match current recovery vault", mismatched_key.stderr.lower())
            paths["auth_pub"].write_text(orig_pub, encoding="utf-8")
            os.chmod(paths["auth_pub"], 0o644)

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

            # 1. Steady-state staged key rotation switches ONLY the atomic `current` symlink +
            #    rotates vault.enc via transitional union authorized.pub — dispatchers untouched!
            orig_elevate_ino = os.stat(paths["elevate_dst"]).st_ino
            orig_cli_ino = os.stat(paths["cli_dst"]).st_ino
            orig_rel = (paths["lib_dst"] / "current").resolve()

            pending_v2 = paths["user_data_dir"] / "vault.enc.pending"
            pub_v2 = root / "pub_v2.pub"
            pub_v2_content, _, _ = _make_vault_and_pub(pending_v2, pub_v2)
            up = _run_coordinated_upgrade(paths, pub_src=str(pub_v2), pending_vault=str(pending_v2))
            self.assertEqual(up.returncode, 0, up.stderr + up.stdout)
            self.assertEqual(os.stat(paths["elevate_dst"]).st_ino, orig_elevate_ino)
            self.assertEqual(os.stat(paths["cli_dst"]).st_ino, orig_cli_ino)
            new_rel = (paths["lib_dst"] / "current").resolve()
            self.assertNotEqual(new_rel, orig_rel)
            # Old superseded release and consumed pending vault were pruned ONLY after activation verified
            self.assertFalse(orig_rel.exists())
            self.assertFalse(pending_v2.exists())
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), pub_v2_content)
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # 2. Legacy v1 installation with Strict Mode enabled migrates cleanly to dispatchers + releases
            #    and restores Strict Mode ONLY after live verification & vault-to-key match pass!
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

            pending_v3 = paths["user_data_dir"] / "vault.enc.pending"
            pub_v3 = root / "pub_v3.pub"
            pub_v3_content, _, _ = _make_vault_and_pub(pending_v3, pub_v3)
            mig = _run_coordinated_upgrade(paths, pub_src=str(pub_v3), pending_vault=str(pending_v3))
            self.assertEqual(mig.returncode, 0, mig.stderr + mig.stdout)
            self.assertTrue((paths["lib_dst"] / "current").is_symlink())
            self.assertFalse(legacy_core.exists())
            self.assertFalse(pending_v3.exists())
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
            prior_vault = paths["vault_file"].read_text(encoding="utf-8")
            pending_next = paths["user_data_dir"] / "vault.enc.pending"
            pub_next = root / "pub_next.pub"
            _make_vault_and_pub(pending_next, pub_next)

            # 1. Pre-commit incompatible verifier aborts BEFORE touching live pointer, vault, or keys!
            bad_src = root / "bad_elevate"
            bad_src.write_text("#!/usr/bin/python3 -I\nimport sys\nsys.exit(2)\n", encoding="utf-8")
            os.chmod(bad_src, 0o755)
            fail_pre = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_next),
                pending_vault=str(pending_next),
                elevate_src=bad_src,
            )
            self.assertNotEqual(fail_pre.returncode, 0)
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), prior_pub)
            self.assertEqual(paths["vault_file"].read_text(encoding="utf-8"), prior_vault)

            # 2. Post-activation failure during rotation where rollback SUCCEEDS & verifies:
            #    restores BOTH prior vault.enc AND prior authorized.pub AND prior release!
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
                '  _orig_verify_live_post_activation "$@"\n'
                '}\n'
            )
            res_verified_rb = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_next),
                pending_vault=str(pending_next),
                extra_bash_before=fail_once_hook,
            )
            self.assertNotEqual(res_verified_rb.returncode, 0)
            self.assertIn("rollback verified", res_verified_rb.stderr.lower())
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), prior_pub)
            self.assertEqual(paths["vault_file"].read_text(encoding="utf-8"), prior_vault)
            # Verified rollback cleaned up temporary backup & failed release
            self.assertEqual(list(lib_parent.glob(".keyhole-backup-*")), [])
            self.assertEqual(list((paths["lib_dst"] / "releases").iterdir()), [prior_rel])
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # 3. Unverified rollback under Strict Mode (visudo fails during both post-activation & rollback):
            #    MUST retain backup + prior release AND disable Strict Mode so normal sudo is available!
            paths["sudoers_strict"].write_text("# strict rule\n", encoding="utf-8")
            os.chmod(paths["sudoers_strict"], 0o440)
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
            res_unverified_rb = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_next),
                pending_vault=str(pending_next),
            )
            self.assertNotEqual(res_unverified_rb.returncode, 0)
            self.assertIn("retaining backup", res_unverified_rb.stderr.lower())
            # Strict Mode MUST NOT be retained after unverified rollback!
            self.assertFalse(paths["sudoers_strict"].exists())
            retained_backups = list(lib_parent.glob(".keyhole-backup-*"))
            self.assertEqual(len(retained_backups), 1)
            self.assertTrue((retained_backups[0] / "authorized.pub").is_file())
            self.assertTrue((retained_backups[0] / "vault.enc").is_file())
            self.assertTrue((retained_backups[0] / "sudoers-strict").is_file())
            self.assertTrue(prior_rel.is_dir())
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), prior_pub)
            self.assertEqual(paths["vault_file"].read_text(encoding="utf-8"), prior_vault)
            # Restore visudo stub and confirm prior stack is still fully functional!
            paths["stub_visudo"].write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

    def test_transitional_union_keys_active_during_vault_promotion_and_mismatched_pub_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = _setup_mock_recovery_stack(root)
            paths["sudoers_strict"].write_text("# strict rule\n", encoding="utf-8")
            os.chmod(paths["sudoers_strict"], 0o440)

            old_vault_doc = json.loads(paths["vault_file"].read_text(encoding="utf-8"))
            old_prim = old_vault_doc["primary_public_b64"]
            old_rec = old_vault_doc["recovery_public_b64"]

            pending_new = paths["user_data_dir"] / "vault.enc.pending"
            pub_new = root / "pub_new.pub"
            pub_new_content, new_prim, new_rec = _make_vault_and_pub(pending_new, pub_new)

            # 1. Passing pub_new WITHOUT --pending-vault (mismatched with active vault.enc) MUST be refused!
            bad_rot = _run_coordinated_upgrade(paths, pub_src=str(pub_new))
            self.assertNotEqual(bad_rot.returncode, 0)
            self.assertIn("do not match", bad_rot.stderr.lower())
            self.assertIn(old_prim, paths["auth_pub"].read_text(encoding="utf-8"))

            # 2. Passing pub_new WITH --pending-vault installs transitional union (old U new)
            #    BEFORE promoting vault.enc.pending -> vault.enc, then narrows to new keys only!
            snapshot_file = root / "pub_during_promotion.txt"
            snapshot_hook = (
                '_real_promote="$(declare -f promote_user_vault_atomically)"\n'
                'eval "${_real_promote/promote_user_vault_atomically/_orig_promote_user_vault_atomically}"\n'
                'promote_user_vault_atomically() {\n'
                f'  cp "$AUTH_PUB_DST" "{snapshot_file}"\n'
                '  _orig_promote_user_vault_atomically "$@"\n'
                '}\n'
            )
            ok_rot = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_new),
                pending_vault=str(pending_new),
                extra_bash_before=snapshot_hook,
            )
            self.assertEqual(ok_rot.returncode, 0, ok_rot.stderr + ok_rot.stdout)

            # At the exact instant vault.enc was promoted, BOTH old and new primary+recovery keys were active!
            union_text = snapshot_file.read_text(encoding="utf-8")
            self.assertIn(f"{old_prim} primary", union_text)
            self.assertIn(f"{old_rec} recovery", union_text)
            self.assertIn(f"{new_prim} primary", union_text)
            self.assertIn(f"{new_rec} recovery", union_text)

            # After completion: narrowed to new keys only, vault.enc updated, pending removed, Strict Mode kept!
            final_pub = paths["auth_pub"].read_text(encoding="utf-8")
            self.assertEqual(final_pub, pub_new_content)
            self.assertNotIn(old_prim, final_pub)
            final_vault = json.loads(paths["vault_file"].read_text(encoding="utf-8"))
            self.assertEqual(final_vault["primary_public_b64"], new_prim)
            self.assertEqual(final_vault["recovery_public_b64"], new_rec)
            self.assertFalse(pending_new.exists())
            self.assertTrue(paths["sudoers_strict"].is_file())
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

    def test_cli_lock_vault_stages_rotation_without_overwriting_active_vault(self) -> None:
        cli_bin = REPO_ROOT / "backend" / "keyhole"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xdg_cfg = root / "config"
            xdg_data = root / "data"
            xdg_state = root / "state"
            vault_dir = xdg_data / "keyhole"
            vault_dir.mkdir(parents=True)

            # Pre-existing active vault.enc
            active_vault = vault_dir / "vault.enc"
            _, old_prim, old_rec = _make_vault_and_pub(active_vault, root / "old.pub")

            # Run lock-vault with is_privilege_helper_installed mocked True -> MUST stage to vault.enc.pending!
            req = json.dumps(
                {
                    "target_kind": "root",
                    "adapter": "openmw",
                    "passphrase": "new-secret-passphrase",
                    "milestones": [{"kind": "spell_cast", "key": "recall", "meta": {}, "label": "Cast Recall"}],
                }
            )
            env = os.environ.copy()
            env["XDG_CONFIG_HOME"] = str(xdg_cfg)
            env["XDG_DATA_HOME"] = str(xdg_data)
            env["XDG_STATE_HOME"] = str(xdg_state)
            code = (
                f"import sys; sys.path.insert(0, {str(REPO_ROOT / 'backend')!r}); "
                "from unittest import mock; import keyhole_core.cli as c; "
                "mock.patch.object(c, 'is_privilege_helper_installed', return_value=True).start(); "
                "raise SystemExit(c.main(['lock-vault']))"
            )
            proc = subprocess.run(
                ["/usr/bin/python3", "-c", code],
                input=req,
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            res = json.loads(proc.stdout)
            self.assertTrue(res["ok"])
            self.assertTrue(res["staged_rotation"])
            # Active vault.enc MUST STILL hold the old keys (untouched until authorized)!
            still_active = json.loads(active_vault.read_text(encoding="utf-8"))
            self.assertEqual(still_active["primary_public_b64"], old_prim)
            self.assertEqual(still_active["recovery_public_b64"], old_rec)
            # New keys were staged in vault.enc.pending + authorized.pub.pending!
            pending_vault = json.loads((vault_dir / "vault.enc.pending").read_text(encoding="utf-8"))
            self.assertEqual(pending_vault["primary_public_b64"], res["primary_public_b64"])
            self.assertEqual(pending_vault["recovery_public_b64"], res["recovery_public_b64"])
            self.assertNotEqual(pending_vault["primary_public_b64"], old_prim)
            pending_pub_text = (vault_dir / "authorized.pub.pending").read_text(encoding="utf-8")
            self.assertIn(res["primary_public_b64"], pending_pub_text)
            self.assertIn(res["recovery_public_b64"], pending_pub_text)

    def test_post_replace_vault_fsync_failure_restores_vault_or_preserves_union_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = _setup_mock_recovery_stack(root)
            lib_parent = paths["lib_dst"].parent

            old_vault_text = paths["vault_file"].read_text(encoding="utf-8")
            old_pub_text = paths["auth_pub"].read_text(encoding="utf-8")
            old_vault_doc = json.loads(old_vault_text)
            old_prim = old_vault_doc["primary_public_b64"]
            old_rec = old_vault_doc["recovery_public_b64"]

            pending_new = paths["user_data_dir"] / "vault.enc.pending"
            pub_new = root / "pub_new.pub"
            _, new_prim, new_rec = _make_vault_and_pub(pending_new, pub_new)

            # Case 1: promote_user_vault_atomically replaces vault.enc with vault_B, THEN fails
            # (simulating directory fsync EIO after os.replace), while rollback restore succeeds.
            # Rollback MUST detect vault_B on disk, restore vault_A, and verify before narrowing keys.
            post_replace_fail_once = (
                '_real_promote="$(declare -f promote_user_vault_atomically)"\n'
                'eval "${_real_promote/promote_user_vault_atomically/_orig_promote_user_vault_atomically}"\n'
                '_promote_calls=0\n'
                'promote_user_vault_atomically() {\n'
                '  _promote_calls=$((_promote_calls + 1))\n'
                '  if [[ $_promote_calls -eq 1 ]]; then\n'
                '    _orig_promote_user_vault_atomically "$@"\n'
                '    echo "Simulated directory fsync failure AFTER os.replace" >&2\n'
                '    return 1\n'
                '  fi\n'
                '  _orig_promote_user_vault_atomically "$@"\n'
                '}\n'
            )
            res1 = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_new),
                pending_vault=str(pending_new),
                extra_bash_before=post_replace_fail_once,
            )
            self.assertNotEqual(res1.returncode, 0)
            self.assertIn("rollback verified", res1.stderr.lower())
            # vault.enc MUST be restored back to old_vault_text (NOT left at vault_B!)
            self.assertEqual(paths["vault_file"].read_text(encoding="utf-8"), old_vault_text)
            self.assertEqual(paths["auth_pub"].read_text(encoding="utf-8"), old_pub_text)
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # Case 2: promote_user_vault_atomically replaces vault.enc with vault_B and fails,
            # AND rollback vault restore ALSO fails (leaving vault_B on disk!).
            # Rollback MUST NOT remove new keys from authorized.pub — transitional union (old U new)
            # MUST remain installed so vault_B's keys still work, Strict Mode disabled, backup kept!
            paths["sudoers_strict"].write_text("# strict rule\n", encoding="utf-8")
            os.chmod(paths["sudoers_strict"], 0o440)
            post_replace_fail_and_restore_fails = (
                '_real_promote="$(declare -f promote_user_vault_atomically)"\n'
                'eval "${_real_promote/promote_user_vault_atomically/_orig_promote_user_vault_atomically}"\n'
                '_promote_calls=0\n'
                'promote_user_vault_atomically() {\n'
                '  _promote_calls=$((_promote_calls + 1))\n'
                '  if [[ $_promote_calls -eq 1 ]]; then\n'
                '    _orig_promote_user_vault_atomically "$@"\n'
                '    return 1\n'
                '  fi\n'
                '  echo "Simulated persistent vault restore failure" >&2\n'
                '  return 1\n'
                '}\n'
            )
            res2 = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_new),
                pending_vault=str(pending_new),
                extra_bash_before=post_replace_fail_and_restore_fails,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("preserving transitional union keys", res2.stderr.lower())
            # vault.enc on disk is still vault_B:
            disk_vault = json.loads(paths["vault_file"].read_text(encoding="utf-8"))
            self.assertEqual(disk_vault["primary_public_b64"], new_prim)
            # authorized.pub MUST still include BOTH old AND new key sets (neither removed)!
            disk_pub = paths["auth_pub"].read_text(encoding="utf-8")
            self.assertIn(f"{old_prim} primary", disk_pub)
            self.assertIn(f"{old_rec} recovery", disk_pub)
            self.assertIn(f"{new_prim} primary", disk_pub)
            self.assertIn(f"{new_rec} recovery", disk_pub)
            # Strict Mode MUST be disabled and backup retained!
            self.assertFalse(paths["sudoers_strict"].exists())
            self.assertEqual(len(list(lib_parent.glob(".keyhole-backup-*"))), 1)
            # And because union keys remain installed, verify_recovery_available STILL passes for vault_B!
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

    def test_staged_release_tree_is_durably_flushed_before_switching_current_pointer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = _setup_mock_recovery_stack(root)
            paths["sudoers_strict"].write_text("# strict rule\n", encoding="utf-8")
            os.chmod(paths["sudoers_strict"], 0o440)
            prior_rel = (paths["lib_dst"] / "current").resolve()

            pending_new = paths["user_data_dir"] / "vault.enc.pending"
            pub_new = root / "pub_new.pub"
            _make_vault_and_pub(pending_new, pub_new)

            # 1. If fsync_tree_strict fails on the staged release, abort BEFORE touching current!
            fail_fsync_release = (
                '_real_fsync_tree="$(declare -f fsync_tree_strict)"\n'
                'eval "${_real_fsync_tree/fsync_tree_strict/_orig_fsync_tree_strict}"\n'
                'fsync_tree_strict() {\n'
                '  if [[ "$1" == */releases/rev-* ]]; then\n'
                '    echo "Simulated staged release fsync EIO" >&2\n'
                '    return 1\n'
                '  fi\n'
                '  _orig_fsync_tree_strict "$@"\n'
                '}\n'
            )
            res_fail = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_new),
                pending_vault=str(pending_new),
                extra_bash_before=fail_fsync_release,
            )
            self.assertNotEqual(res_fail.returncode, 0)
            self.assertIn("durably flush staged release", res_fail.stderr.lower())
            self.assertEqual((paths["lib_dst"] / "current").resolve(), prior_rel)
            self.assertTrue(paths["sudoers_strict"].is_file())
            self.assertEqual(_run_preflight_in_conditional(paths).returncode, 0)

            # 2. On a normal upgrade, confirm fsync_tree_strict(new_rel) + fsync_dir_strict($LIB_DST)
            #    strictly precede _atomic_switch_current!
            order_log = root / "durability_order.log"
            trace_hooks = (
                '_real_fsync_tree="$(declare -f fsync_tree_strict)"\n'
                'eval "${_real_fsync_tree/fsync_tree_strict/_orig_fsync_tree_strict}"\n'
                'fsync_tree_strict() {\n'
                f'  echo "FSYNC_TREE:$1" >> "{order_log}"\n'
                '  _orig_fsync_tree_strict "$@"\n'
                '}\n'
                '_real_switch="$(declare -f _atomic_switch_current)"\n'
                'eval "${_real_switch/_atomic_switch_current/_orig_atomic_switch_current}"\n'
                '_atomic_switch_current() {\n'
                f'  echo "SWITCH_CURRENT:$1" >> "{order_log}"\n'
                '  _orig_atomic_switch_current "$@"\n'
                '}\n'
            )
            res_ok = _run_coordinated_upgrade(
                paths,
                pub_src=str(pub_new),
                pending_vault=str(pending_new),
                extra_bash_before=trace_hooks,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
            events = order_log.read_text(encoding="utf-8").splitlines()
            rel_fsync_idxs = [i for i, e in enumerate(events) if e.startswith("FSYNC_TREE:") and "/releases/rev-" in e]
            switch_idxs = [i for i, e in enumerate(events) if e.startswith("SWITCH_CURRENT:")]
            self.assertTrue(rel_fsync_idxs and switch_idxs, events)
            self.assertLess(rel_fsync_idxs[0], switch_idxs[0], events)

    def test_user_vault_ops_drop_privileges_before_opening_vault_and_use_exclusive_dir_fd(self) -> None:
        from unittest import mock
        from keyhole_core import priv_ops

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault_dir"
            vault_dir.mkdir(mode=0o700)
            os.chmod(vault_dir, 0o700)
            pending = vault_dir / "vault.enc.pending"
            dst = vault_dir / "vault.enc"
            pending.write_text('{"version":1,"gen":"new"}\n', encoding="utf-8")
            dst.write_text('{"version":1,"gen":"old"}\n', encoding="utf-8")

            # 1. Pre-existing predictable temp name / hardlink MUST NOT be opened, truncated, or modified.
            sentinel = root / "outside_sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH", encoding="utf-8")
            decoy_tmp = vault_dir / f".vault.enc.new.{os.getpid()}"
            os.link(sentinel, decoy_tmp)

            priv_ops.user_promote_vault(str(pending), str(dst), os.getuid(), os.getgid(), is_root_backup=False)
            self.assertEqual(dst.read_text(encoding="utf-8"), '{"version":1,"gen":"new"}\n')
            self.assertEqual(stat.S_IMODE(os.stat(dst).st_mode), 0o600)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")
            self.assertEqual(decoy_tmp.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

            # 2. Simulated root execution: verify privileges drop (setgroups -> setresgid -> setresuid)
            #    strictly BEFORE opening the user's vault directory, and temp creation uses O_EXCL + dir_fd.
            target_uid, target_gid = 1234, 1234
            real_open = os.open
            real_fstat = os.fstat
            real_lstat = os.lstat
            real_replace = os.replace
            events: list[tuple] = []
            open_calls: list[tuple[str, int, int | None]] = []
            replace_calls: list[tuple[str, str, int | None, int | None]] = []
            fchown_calls: list[tuple] = []

            def _fake_stat_uid(st: os.stat_result, uid_val: int) -> os.stat_result:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid_val, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            def _spy_open(path, flags, mode=0o777, *, dir_fd=None):
                events.append(("open", str(path), flags, dir_fd))
                open_calls.append((str(path), flags, dir_fd))
                return real_open(path, flags, mode, dir_fd=dir_fd)

            def _spy_replace(src, dst_name, *, src_dir_fd=None, dst_dir_fd=None):
                events.append(("replace", str(src), str(dst_name), src_dir_fd, dst_dir_fd))
                replace_calls.append((str(src), str(dst_name), src_dir_fd, dst_dir_fd))
                return real_replace(src, dst_name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            # Forward promotion (is_root_backup=False): drop MUST precede ALL os.open calls!
            pending.write_text('{"version":1,"gen":"fwd"}\n', encoding="utf-8")
            with (
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.object(os, "setgroups", side_effect=lambda g: events.append(("setgroups", list(g)))),
                mock.patch.object(os, "setresgid", side_effect=lambda r, e, s: events.append(("setresgid", r, e, s))),
                mock.patch.object(os, "setresuid", side_effect=lambda r, e, s: events.append(("setresuid", r, e, s))),
                mock.patch.object(os, "getresuid", return_value=(target_uid, target_uid, target_uid)),
                mock.patch.object(os, "getresgid", return_value=(target_gid, target_gid, target_gid)),
                mock.patch.object(os, "fchown", side_effect=lambda *a: fchown_calls.append(a)),
                mock.patch.object(os, "open", side_effect=_spy_open),
                mock.patch.object(os, "fstat", side_effect=lambda fd: _fake_stat_uid(real_fstat(fd), target_uid)),
                mock.patch.object(os, "lstat", side_effect=lambda p, **kw: _fake_stat_uid(real_lstat(p, **kw), target_uid)),
                mock.patch.object(os, "replace", side_effect=_spy_replace),
            ):
                priv_ops.user_promote_vault(str(pending), str(dst), target_uid, target_gid, is_root_backup=False)

            self.assertEqual(events[:3], [
                ("setgroups", []),
                ("setresgid", target_gid, target_gid, target_gid),
                ("setresuid", target_uid, target_uid, target_uid),
            ])
            self.assertEqual(fchown_calls, [])
            # Verify exclusive O_CREAT | O_EXCL | O_NOFOLLOW temp creation inside dir_fd (never O_TRUNC!)
            tmp_opens = [c for c in open_calls if c[0].startswith(".vault.enc.new.")]
            self.assertEqual(len(tmp_opens), 1, open_calls)
            tmp_name, tmp_flags, tmp_dfd = tmp_opens[0]
            self.assertIsNotNone(tmp_dfd)
            self.assertTrue(tmp_flags & os.O_CREAT)
            self.assertTrue(tmp_flags & os.O_EXCL)
            self.assertFalse(tmp_flags & os.O_TRUNC)
            self.assertTrue(tmp_flags & getattr(os, "O_NOFOLLOW", 0))
            self.assertNotEqual(tmp_name, f".vault.enc.new.{os.getpid()}")
            # Verify atomic os.replace used src_dir_fd == dst_dir_fd == tmp_dfd
            self.assertEqual(len(replace_calls), 1)
            self.assertEqual(replace_calls[0][2], tmp_dfd)
            self.assertEqual(replace_calls[0][3], tmp_dfd)

            # Rollback restore (is_root_backup=True): read root backup FIRST, THEN drop BEFORE opening vault_dir!
            backup_file = root / "backup_vault.enc"
            backup_file.write_text('{"version":1,"gen":"restored"}\n', encoding="utf-8")
            events.clear()
            dropped = {"v": False}

            def _mark_uid(r, e, s):
                dropped["v"] = True
                events.append(("setresuid", r, e, s))

            with (
                mock.patch.object(os, "geteuid", side_effect=lambda: target_uid if dropped["v"] else 0),
                mock.patch.object(os, "setgroups", side_effect=lambda g: events.append(("setgroups", list(g)))),
                mock.patch.object(os, "setresgid", side_effect=lambda r, e, s: events.append(("setresgid", r, e, s))),
                mock.patch.object(os, "setresuid", side_effect=_mark_uid),
                mock.patch.object(os, "getresuid", return_value=(target_uid, target_uid, target_uid)),
                mock.patch.object(os, "getresgid", return_value=(target_gid, target_gid, target_gid)),
                mock.patch.object(os, "open", side_effect=_spy_open),
                mock.patch.object(os, "fstat", side_effect=lambda fd: _fake_stat_uid(real_fstat(fd), target_uid if dropped["v"] else 0)),
                mock.patch.object(os, "lstat", side_effect=lambda p, **kw: _fake_stat_uid(real_lstat(p, **kw), target_uid)),
                mock.patch.object(os, "replace", side_effect=_spy_replace),
            ):
                priv_ops.user_promote_vault(str(backup_file), str(dst), target_uid, target_gid, is_root_backup=True)

            drop_idx = next(i for i, e in enumerate(events) if e[0] == "setresuid")
            vault_dir_open_idx = next(i for i, e in enumerate(events) if e[0] == "open" and str(vault_dir) in e[1])
            self.assertLess(drop_idx, vault_dir_open_idx, events)
            self.assertEqual(dst.read_text(encoding="utf-8"), '{"version":1,"gen":"restored"}\n')

            # Refusing uid=0 when running as root
            with mock.patch.object(os, "geteuid", return_value=0):
                with self.assertRaises(PermissionError):
                    priv_ops.drop_to_user(0, 0)

            # 3. Refuse group/world-writable vault dir, symlinked vault dir, symlinked vault.enc, and outside pending vault
            os.chmod(vault_dir, 0o777)
            with self.assertRaises(PermissionError):
                priv_ops.user_promote_vault(str(pending), str(dst), os.getuid(), os.getgid(), is_root_backup=False)
            with self.assertRaises(PermissionError):
                priv_ops.user_read_vault(str(dst), os.getuid(), os.getgid())
            with self.assertRaises(PermissionError):
                priv_ops.user_unlink_vault(str(pending), os.getuid(), os.getgid())
            os.chmod(vault_dir, 0o700)

            sym_dir = root / "sym_vault_dir"
            sym_dir.symlink_to(vault_dir)
            with self.assertRaises(OSError):
                priv_ops.user_promote_vault(str(sym_dir / "vault.enc.pending"), str(sym_dir / "vault.enc"), os.getuid(), os.getgid(), is_root_backup=False)

            outside_pending = root / "outside.pending"
            outside_pending.write_text('{"version":1}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                priv_ops.user_promote_vault(str(outside_pending), str(dst), os.getuid(), os.getgid(), is_root_backup=False)

            dst.unlink()
            dst.symlink_to(sentinel)
            with self.assertRaises(ValueError):
                priv_ops.user_promote_vault(str(pending), str(dst), os.getuid(), os.getgid(), is_root_backup=False)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

            # 4. Root atomic_install_root also refuses world-writable dir and uses O_EXCL + random name
            sys_dir = root / "sys_dir"
            sys_dir.mkdir(mode=0o755)
            os.chmod(sys_dir, 0o755)
            sys_src = root / "sys_src"
            sys_src.write_text("root-payload", encoding="utf-8")
            sys_dst = sys_dir / "authorized.pub"
            sys_decoy = sys_dir / f".authorized.pub.new.{os.getpid()}"
            os.link(sentinel, sys_decoy)
            priv_ops.atomic_install_root(0o644, sys_src, sys_dst)
            self.assertEqual(sys_dst.read_text(encoding="utf-8"), "root-payload")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

            os.chmod(sys_dir, 0o777)
            with self.assertRaises(PermissionError):
                priv_ops.atomic_install_root(0o644, sys_src, sys_dst)


if __name__ == "__main__":
    unittest.main()
