"""End-to-end tests of `keyhole-elevate` Ed25519 challenge-response with 1-byte ACK/NACK."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.crypto import generate_ed25519_keypair
from keyhole_core.elevate_client import OneShotSignerServer
from keyhole_core.vault import authorized_pub_contents

ELEVATE_BIN = REPO_ROOT / "backend" / "keyhole-elevate"


class TestElevateHandshake(unittest.TestCase):
    def _run_elevate(self, pub_file: Path, sock_dir: Path, sock_path: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                str(ELEVATE_BIN),
                "--auth-sock",
                str(sock_path),
                "--test-authorized-pub",
                str(pub_file),
                "--test-sock-dir",
                str(sock_dir),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_valid_primary_and_recovery_keys_return_ack(self) -> None:
        primary = generate_ed25519_keypair()
        recovery = generate_ed25519_keypair()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(
                authorized_pub_contents(primary.public_b64(), recovery.public_b64()),
                encoding="utf-8",
            )
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)

            for key_bundle in (primary, recovery):
                signer = OneShotSignerServer(key_bundle.private_bytes, sock_dir=sock_dir, timeout=5.0)
                sock_path = signer.start()
                proc = self._run_elevate(pub_file, sock_dir, sock_path)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("VERIFIED_OK", proc.stdout)
                self.assertTrue(signer.wait(timeout=2.0))
                self.assertFalse(sock_path.exists())

    def test_unauthorized_key_returns_nack_so_client_never_reports_false_unlock(self) -> None:
        primary = generate_ed25519_keypair()
        recovery = generate_ed25519_keypair()
        attacker = generate_ed25519_keypair()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(
                authorized_pub_contents(primary.public_b64(), recovery.public_b64()),
                encoding="utf-8",
            )
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)

            signer = OneShotSignerServer(attacker.private_bytes, sock_dir=sock_dir, timeout=5.0)
            sock_path = signer.start()
            proc = self._run_elevate(pub_file, sock_dir, sock_path)
            self.assertEqual(proc.returncode, 13)
            self.assertIn("verification failed", proc.stderr.lower())
            # Audit fix check: signer.wait() MUST return False on NACK!
            self.assertFalse(signer.wait(timeout=2.0))
            self.assertIn("rejected", (signer.error or "").lower())

    def test_symlink_socket_is_refused(self) -> None:
        primary = generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(f"{primary.public_b64()} primary\n", encoding="utf-8")
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)

            signer = OneShotSignerServer(primary.private_bytes, sock_dir=sock_dir, timeout=5.0)
            real_sock = signer.start()
            link_sock = sock_dir / "symlink.sock"
            link_sock.symlink_to(real_sock)

            proc = self._run_elevate(pub_file, sock_dir, link_sock)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("symlink", proc.stderr.lower())
            signer._cleanup_socket()


if __name__ == "__main__":
    unittest.main()
