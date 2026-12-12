"""End-to-end and failure-path regression tests for Keyhole gocryptfs folder vaults."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core import folders as folders_mod
from keyhole_core.folders import (
    create_folder_vault,
    is_gocryptfs_available,
    is_path_mounted,
    is_vault_mounted,
    list_folder_vaults,
    lock_folder,
    recover_and_mount_folder,
    unencrypt_folder,
    unlock_and_mount_folder,
    validate_folder_mount_path,
)
from keyhole_core.protocol import Milestone, canonicalize_sequence


class TestFolderVaults(unittest.TestCase):
    def test_refuses_forbidden_system_and_home_paths(self) -> None:
        for bad in ("/", "/etc", str(Path.home()), str(Path.home() / ".ssh"), ""):
            with self.assertRaises(ValueError):
                validate_folder_mount_path(bad)

    def test_mount_identity_distinguishes_foreign_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mp = root / "My Vault"
            cipher_ours = root / "store" / "ours" / "cipher"
            cipher_other = root / "store" / "other" / "cipher"
            mp.mkdir(parents=True)
            cipher_ours.mkdir(parents=True)
            cipher_other.mkdir(parents=True)

            # Escape spaces as /proc/mounts does (\040)
            mp_esc = str(mp.resolve()).replace(" ", "\\040")
            ours_esc = str(cipher_ours.resolve()).replace(" ", "\\040")
            other_esc = str(cipher_other.resolve()).replace(" ", "\\040")

            proc_mounts = root / "proc_mounts"

            # Foreign non-gocryptfs mount at the same path
            proc_mounts.write_text(f"/dev/sdb1 {mp_esc} ext4 rw 0 0\n", encoding="utf-8")
            self.assertTrue(is_path_mounted(mp, proc_mounts_path=proc_mounts))
            self.assertFalse(is_vault_mounted(mp, cipher_ours, proc_mounts_path=proc_mounts))

            # Different gocryptfs vault mounted at the same path
            proc_mounts.write_text(f"{other_esc} {mp_esc} fuse.gocryptfs rw 0 0\n", encoding="utf-8")
            self.assertFalse(is_vault_mounted(mp, cipher_ours, proc_mounts_path=proc_mounts))
            self.assertTrue(is_vault_mounted(mp, cipher_other, proc_mounts_path=proc_mounts))

            # Exact vault mount matches
            proc_mounts.write_text(f"{ours_esc} {mp_esc} fuse.gocryptfs rw 0 0\n", encoding="utf-8")
            self.assertTrue(is_vault_mounted(mp, cipher_ours, proc_mounts_path=proc_mounts))

            # Stacked mount: our vault underneath, foreign filesystem mounted ON TOP!
            # Must inspect only the active (topmost) mount exposed at mp -> False.
            proc_mounts.write_text(
                f"{ours_esc} {mp_esc} fuse.gocryptfs rw 0 0\n"
                f"/dev/sdb1 {mp_esc} ext4 rw 0 0\n",
                encoding="utf-8",
            )
            self.assertFalse(is_vault_mounted(mp, cipher_ours, proc_mounts_path=proc_mounts))

            # Stacked mount: our vault underneath, ANOTHER gocryptfs vault mounted ON TOP -> False.
            proc_mounts.write_text(
                f"{ours_esc} {mp_esc} fuse.gocryptfs rw 0 0\n"
                f"{other_esc} {mp_esc} fuse.gocryptfs rw 0 0\n",
                encoding="utf-8",
            )
            self.assertFalse(is_vault_mounted(mp, cipher_ours, proc_mounts_path=proc_mounts))
            self.assertTrue(is_vault_mounted(mp, cipher_other, proc_mounts_path=proc_mounts))

            # Stacked mount via /proc/self/mountinfo (also verifies active st_dev!)
            st = os.stat(mp)
            actual_dev = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
            mountinfo = root / "mountinfo"

            # Vault active and matching st_dev -> True
            mountinfo.write_text(
                f"101 40 {actual_dev} / {mp_esc} rw - fuse.gocryptfs {ours_esc} rw\n",
                encoding="utf-8",
            )
            self.assertTrue(is_vault_mounted(mp, cipher_ours, mountinfo_path=mountinfo))

            # Stacked mount (mount_id 102 with parent_id 101) obscures vault 101 -> False
            mountinfo.write_text(
                f"101 40 0:999 / {mp_esc} rw - fuse.gocryptfs {ours_esc} rw\n"
                f"102 101 {actual_dev} / {mp_esc} rw - tmpfs tmpfs rw\n",
                encoding="utf-8",
            )
            self.assertFalse(is_vault_mounted(mp, cipher_ours, mountinfo_path=mountinfo))

            # Ancestor overmount: mountinfo lists vault on 0:999, but os.stat(mp).st_dev differs -> False
            mountinfo.write_text(
                f"101 40 0:999 / {mp_esc} rw - fuse.gocryptfs {ours_esc} rw\n",
                encoding="utf-8",
            )
            self.assertFalse(is_vault_mounted(mp, cipher_ours, mountinfo_path=mountinfo))

    @unittest.skipUnless(is_gocryptfs_available(), "gocryptfs/fusermount3 not installed")
    def test_fsync_failure_aborts_before_deleting_plaintext_originals(self) -> None:
        seq = [Milestone("spell_cast", "recall")]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folders_dir = root / "store"
            target_dir = root / "Important"
            (target_dir / "nested").mkdir(parents=True)
            (target_dir / "keep.txt").write_text("must survive fsync failure", encoding="utf-8")
            (target_dir / "nested" / "deep.txt").write_text("deep file", encoding="utf-8")

            # Simulate an I/O error during os.fsync while flushing encrypted backing files/dirs
            with mock.patch("os.fsync", side_effect=OSError("simulated fsync EIO")):
                with self.assertRaises(OSError):
                    create_folder_vault(
                        mount_path_raw=str(target_dir),
                        milestones=seq,
                        passphrase="secret-pass",
                        adapter="openmw",
                        folders_dir=folders_dir,
                        iterations=1,
                        memory_kb=8192,
                        lanes=1,
                    )

            # Plaintext originals MUST remain 100% intact and uncommitted vault cleaned up!
            self.assertEqual((target_dir / "keep.txt").read_text(encoding="utf-8"), "must survive fsync failure")
            self.assertEqual((target_dir / "nested" / "deep.txt").read_text(encoding="utf-8"), "deep file")
            self.assertEqual(list_folder_vaults(folders_dir), [])

    def test_fsync_tree_propagates_directory_enumeration_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tree = root / "backing"
            unreadable = tree / "sub"
            unreadable.mkdir(parents=True)
            (unreadable / "secret.bin").write_bytes(b"ciphertext")

            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(OSError):
                    folders_mod._fsync_tree(tree)
            finally:
                os.chmod(unreadable, 0o700)

    @unittest.skipUnless(is_gocryptfs_available(), "gocryptfs/fusermount3 not installed")
    def test_create_failure_before_commit_preserves_originals(self) -> None:
        seq = [Milestone("spell_cast", "recall")]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folders_dir = root / "store"
            target_dir = root / "Important"
            target_dir.mkdir()
            (target_dir / "keep.txt").write_text("must survive crash", encoding="utf-8")

            # Simulate crash while committing vault.enc (after gocryptfs copy succeeded)
            with mock.patch.object(folders_mod, "_write_durable_json", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    create_folder_vault(
                        mount_path_raw=str(target_dir),
                        milestones=seq,
                        passphrase="secret-pass",
                        adapter="openmw",
                        folders_dir=folders_dir,
                        iterations=1,
                        memory_kb=8192,
                        lanes=1,
                    )

            # Originals MUST be completely untouched and incomplete vault cleaned up
            self.assertEqual((target_dir / "keep.txt").read_text(encoding="utf-8"), "must survive crash")
            self.assertEqual(list_folder_vaults(folders_dir), [])

    @unittest.skipUnless(is_gocryptfs_available(), "gocryptfs/fusermount3 not installed")
    def test_create_failure_during_plaintext_cleanup_retains_committed_vault(self) -> None:
        seq = [Milestone("spell_cast", "recall")]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folders_dir = root / "store"
            target_dir = root / "Important"
            target_dir.mkdir()
            (target_dir / "keep.txt").write_text("must stay recoverable", encoding="utf-8")

            orig_unlink = Path.unlink

            def fail_target_unlink(self_path: Path, *args, **kwargs):
                if self_path.name == "keep.txt":
                    raise PermissionError("simulated unlink failure")
                return orig_unlink(self_path, *args, **kwargs)

            with mock.patch.object(Path, "unlink", fail_target_unlink):
                with self.assertRaises(RuntimeError) as ctx:
                    create_folder_vault(
                        mount_path_raw=str(target_dir),
                        milestones=seq,
                        passphrase="secret-pass",
                        adapter="openmw",
                        folders_dir=folders_dir,
                        iterations=1,
                        memory_kb=8192,
                        lanes=1,
                    )
            self.assertIn("preserved", str(ctx.exception).lower())
            # Both original file AND committed encrypted vault must exist!
            self.assertTrue((target_dir / "keep.txt").is_file())
            vaults = list_folder_vaults(folders_dir)
            self.assertEqual(len(vaults), 1)
            self.assertTrue((folders_dir / vaults[0]["slug"] / "vault.enc").is_file())
            self.assertTrue((folders_dir / vaults[0]["slug"] / "cipher").is_dir())

    @unittest.skipUnless(is_gocryptfs_available(), "gocryptfs/fusermount3 not installed")
    def test_create_migrate_unlock_lock_foreign_mount_check_and_unencrypt(self) -> None:
        seq = [
            Milestone("spell_cast", "recall"),
            Milestone("barter_buy", "amulet_common_01", {"gold": 5}),
        ]
        canonical = canonicalize_sequence(seq)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folders_dir = root / "store"
            target_dir = root / "SecretNotes"
            target_dir.mkdir()
            (target_dir / "diary.txt").write_text("Nerevarine secret notes", encoding="utf-8")

            created = create_folder_vault(
                mount_path_raw=str(target_dir),
                milestones=seq,
                passphrase="azura-moon-and-star",
                adapter="openmw",
                name="Secret Notes",
                folders_dir=folders_dir,
                iterations=1,
                memory_kb=8192,
                lanes=1,
            )
            self.assertEqual(created.migrated_items, 1)
            self.assertFalse(is_path_mounted(target_dir))
            self.assertEqual(list(target_dir.iterdir()), [])

            # Refuses unencrypt if a foreign mount is reported at target_dir
            with (
                mock.patch.object(folders_mod, "is_vault_mounted", return_value=False),
                mock.patch.object(folders_mod, "is_path_mounted", return_value=True),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    unencrypt_folder(created.slug, folders_dir)
                self.assertIn("not backed by this vault", str(ctx.exception).lower())
                # Vault must remain untouched
                self.assertTrue((folders_dir / created.slug / "cipher").is_dir())

            # Wrong passphrase fails
            ok_bad, _msg, _mp = unlock_and_mount_folder(
                created.slug,
                canonical_sequence=canonical,
                passphrase="wrong",
                folders_dir=folders_dir,
            )
            self.assertFalse(ok_bad)
            self.assertFalse(is_path_mounted(target_dir))

            # Correct sequence + passphrase mounts decrypted files with verified backing identity
            ok, _msg, mp = unlock_and_mount_folder(
                created.slug,
                canonical_sequence=canonical,
                passphrase="azura-moon-and-star",
                folders_dir=folders_dir,
            )
            try:
                self.assertTrue(ok)
                self.assertEqual(mp, target_dir)
                self.assertTrue(is_vault_mounted(target_dir, folders_dir / created.slug / "cipher"))
                self.assertEqual((target_dir / "diary.txt").read_text(encoding="utf-8"), "Nerevarine secret notes")
                (target_dir / "new.txt").write_text("added while unlocked", encoding="utf-8")
            finally:
                lock_folder(created.slug, folders_dir)

            self.assertFalse(is_path_mounted(target_dir))
            self.assertEqual(list(target_dir.iterdir()), [])

            # Refuses to unencrypt while locked
            with self.assertRaises(RuntimeError):
                unencrypt_folder(created.slug, folders_dir)

            # Offline Base32 recovery key mounts the folder and preserves both files
            rec_mp = recover_and_mount_folder(created.slug, created.recovery_key_formatted, folders_dir=folders_dir)
            self.assertEqual(rec_mp, target_dir)
            self.assertTrue(is_vault_mounted(target_dir, folders_dir / created.slug / "cipher"))
            self.assertEqual((target_dir / "diary.txt").read_text(encoding="utf-8"), "Nerevarine secret notes")
            self.assertEqual((target_dir / "new.txt").read_text(encoding="utf-8"), "added while unlocked")

            # Permanently unencrypt: restores plaintext, unmounts FUSE, and deletes encrypted store
            ok_unenc, msg_unenc = unencrypt_folder(created.slug, folders_dir)
            self.assertTrue(ok_unenc, msg_unenc)
            self.assertFalse(is_path_mounted(target_dir))
            self.assertEqual(list_folder_vaults(folders_dir), [])
            self.assertFalse((folders_dir / created.slug).exists())
            self.assertEqual((target_dir / "diary.txt").read_text(encoding="utf-8"), "Nerevarine secret notes")
            self.assertEqual((target_dir / "new.txt").read_text(encoding="utf-8"), "added while unlocked")


if __name__ == "__main__":
    unittest.main()
