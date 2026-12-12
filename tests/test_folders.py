"""End-to-end tests for Keyhole gocryptfs encrypted folder vaults."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.folders import (
    create_folder_vault,
    is_gocryptfs_available,
    is_path_mounted,
    list_folder_vaults,
    lock_all_folders,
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

    @unittest.skipUnless(is_gocryptfs_available(), "gocryptfs/fusermount3 not installed")
    def test_create_migrate_unlock_lock_and_recover_folder(self) -> None:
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
            # After creation, folder is sealed (empty mountpoint, plaintext removed)
            self.assertFalse(is_path_mounted(target_dir))
            self.assertEqual(list(target_dir.iterdir()), [])

            listing = list_folder_vaults(folders_dir)
            self.assertEqual(len(listing), 1)
            self.assertFalse(listing[0]["unlocked"])

            # Wrong passphrase fails
            ok_bad, _msg, _mp = unlock_and_mount_folder(
                created.slug,
                canonical_sequence=canonical,
                passphrase="wrong",
                folders_dir=folders_dir,
            )
            self.assertFalse(ok_bad)
            self.assertFalse(is_path_mounted(target_dir))

            # Correct sequence + passphrase mounts decrypted files
            ok, _msg, mp = unlock_and_mount_folder(
                created.slug,
                canonical_sequence=canonical,
                passphrase="azura-moon-and-star",
                folders_dir=folders_dir,
            )
            try:
                self.assertTrue(ok)
                self.assertEqual(mp, target_dir)
                self.assertTrue(is_path_mounted(target_dir))
                self.assertEqual((target_dir / "diary.txt").read_text(encoding="utf-8"), "Nerevarine secret notes")
                # Write a new file while unlocked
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
