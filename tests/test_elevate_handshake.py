"""End-to-end tests of `keyhole-elevate` bound Ed25519 challenge-response (v2)."""

from __future__ import annotations

import os
import secrets
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.crypto import (
    build_elevate_transcript,
    generate_ed25519_keypair,
    sign_elevate_transcript,
)
from keyhole_core.elevate_client import (
    OneShotSignerServer,
    launch_superuser_terminal,
    run_tty_recovery,
)
from keyhole_core.vault import authorized_pub_contents

ELEVATE_BIN = REPO_ROOT / "backend" / "keyhole-elevate"


class TestElevateHandshake(unittest.TestCase):
    def _spawn_elevate(
        self,
        pub_file: Path,
        sock_dir: Path,
        sock_path: Path,
        session_id_hex: str,
    ) -> subprocess.Popen[str]:
        return subprocess.Popen(
            [
                str(ELEVATE_BIN),
                "--auth-sock",
                str(sock_path),
                "--session-id",
                session_id_hex,
                "--test-authorized-pub",
                str(pub_file),
                "--test-sock-dir",
                str(sock_dir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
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
                signer = OneShotSignerServer(
                    key_bundle.private_bytes,
                    sock_dir=sock_dir,
                    timeout=5.0,
                    expected_peer_uid=os.getuid(),
                )
                sock_path = signer.start()
                proc = self._spawn_elevate(pub_file, sock_dir, sock_path, signer.session_id.hex())
                self.assertTrue(signer.bind_ancestor_pid(proc.pid))
                stdout, stderr = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertIn("VERIFIED_OK", stdout)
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

            signer = OneShotSignerServer(
                attacker.private_bytes,
                sock_dir=sock_dir,
                timeout=5.0,
                expected_peer_uid=os.getuid(),
            )
            sock_path = signer.start()
            proc = self._spawn_elevate(pub_file, sock_dir, sock_path, signer.session_id.hex())
            self.assertTrue(signer.bind_ancestor_pid(proc.pid))
            _stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 13)
            self.assertIn("verification failed", stderr.lower())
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

            signer = OneShotSignerServer(
                primary.private_bytes,
                sock_dir=sock_dir,
                timeout=5.0,
                expected_peer_uid=os.getuid(),
            )
            real_sock = signer.start()
            link_sock = sock_dir / "symlink.sock"
            link_sock.symlink_to(real_sock)

            proc = self._spawn_elevate(pub_file, sock_dir, link_sock, signer.session_id.hex())
            signer.bind_ancestor_pid(proc.pid)
            _stdout, stderr = proc.communicate(timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("symlink", stderr.lower())
            signer.abort("test done")
            signer.wait(timeout=1.0)

    def test_default_root_peer_uid_rejects_non_root_oracle_connection(self) -> None:
        if os.getuid() == 0:
            self.skipTest("Test verifies non-root rejection against default expected_peer_uid=0")
        primary = generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as td:
            sock_dir = Path(td) / "socks"
            sock_dir.mkdir(mode=0o700)

            # Default expected_peer_uid=0 MUST reject a same-UID non-root process!
            signer = OneShotSignerServer(primary.private_bytes, sock_dir=sock_dir, timeout=1.5)
            sock_path = signer.start()
            signer.bind_ancestor_pid(os.getpid())

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.settimeout(2.0)
                cli.connect(str(sock_path))
                cli.sendall(signer.session_id + secrets.token_bytes(32))
                reply = cli.recv(64)
            # Must NOT receive a 64-byte signature (gets 1-byte NACK / EOF instead)
            self.assertNotEqual(len(reply), 64)
            signer.abort("done")
            self.assertFalse(signer.wait(timeout=2.0))
            self.assertGreaterEqual(signer.rejected_peers, 1)

    def test_rogue_sibling_process_with_stolen_session_id_is_rejected_while_bound_child_succeeds(self) -> None:
        primary = generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(f"{primary.public_b64()} primary\n", encoding="utf-8")
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)

            signer = OneShotSignerServer(
                primary.private_bytes,
                sock_dir=sock_dir,
                timeout=5.0,
                expected_peer_uid=os.getuid(),
            )
            sock_path = signer.start()

            # Authorized launcher wrapper (simulating terminal/sudo) waits briefly then spawns keyhole-elevate
            wrapper = root / "auth_wrapper.py"
            wrapper.write_text(
                "#!/usr/bin/python3\n"
                "import subprocess, sys, time\n"
                "time.sleep(0.25)\n"
                "raise SystemExit(subprocess.call(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            os.chmod(wrapper, stat.S_IRWXU)

            elevate_args = [
                str(ELEVATE_BIN),
                "--auth-sock",
                str(sock_path),
                "--session-id",
                signer.session_id.hex(),
                "--test-authorized-pub",
                str(pub_file),
                "--test-sock-dir",
                str(sock_dir),
            ]
            auth_proc = subprocess.Popen(
                [str(wrapper), *elevate_args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertTrue(signer.bind_ancestor_pid(auth_proc.pid))

            # Rogue sibling spawns its OWN keyhole-elevate with the STOLEN sock_path AND STOLEN session_id!
            rogue_proc = self._spawn_elevate(pub_file, sock_dir, sock_path, signer.session_id.hex())
            rogue_out, rogue_err = rogue_proc.communicate(timeout=5)
            self.assertNotEqual(rogue_proc.returncode, 0, "Rogue sibling MUST NOT receive a root signature!")
            self.assertNotIn("VERIFIED_OK", rogue_out)
            self.assertTrue(rogue_err)

            # Genuine bound descendant MUST still complete handshake and succeed!
            auth_out, auth_err = auth_proc.communicate(timeout=10)
            self.assertEqual(auth_proc.returncode, 0, auth_err)
            self.assertIn("VERIFIED_OK", auth_out)
            self.assertTrue(signer.wait(timeout=2.0))
            self.assertGreaterEqual(signer.rejected_peers, 1)

    def test_wrong_session_id_is_rejected_without_signature(self) -> None:
        primary = generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(f"{primary.public_b64()} primary\n", encoding="utf-8")
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)

            signer = OneShotSignerServer(
                primary.private_bytes,
                sock_dir=sock_dir,
                timeout=1.5,
                expected_peer_uid=os.getuid(),
            )
            sock_path = signer.start()
            wrong_sid = secrets.token_bytes(32).hex()
            proc = self._spawn_elevate(pub_file, sock_dir, sock_path, wrong_sid)
            self.assertTrue(signer.bind_ancestor_pid(proc.pid))
            proc_out, _proc_err = proc.communicate(timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("VERIFIED_OK", proc_out)
            signer.abort("done")
            self.assertFalse(signer.wait(timeout=2.0))
            self.assertGreaterEqual(signer.rejected_peers, 1)

    def test_relayed_signature_for_different_pid_is_rejected_by_elevate(self) -> None:
        primary = generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(f"{primary.public_b64()} primary\n", encoding="utf-8")
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)
            sock_path = sock_dir / "relay.sock"
            session_id = secrets.token_bytes(32)

            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(1)
            ack_holder: list[bytes] = []

            def fake_relay_signer() -> None:
                with srv:
                    conn, _ = srv.accept()
                    with conn:
                        creds = conn.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), struct.calcsize("3i"))
                        peer_pid, peer_uid, _gid = struct.unpack("3i", creds)
                        payload = b""
                        while len(payload) < 64:
                            payload += conn.recv(64 - len(payload))
                        sid, nonce = payload[:32], payload[32:]
                        # Sign for WRONG PID (peer_pid + 1) to simulate a relayed signature!
                        bad_transcript = build_elevate_transcript(
                            session_id=sid,
                            peer_uid=peer_uid,
                            peer_pid=peer_pid + 1,
                            signer_uid=os.getuid(),
                            nonce=nonce,
                        )
                        conn.sendall(sign_elevate_transcript(primary.private_bytes, bad_transcript))
                        ack_holder.append(conn.recv(1))

            t = threading.Thread(target=fake_relay_signer, daemon=True)
            t.start()
            proc = self._spawn_elevate(pub_file, sock_dir, sock_path, session_id.hex())
            _out, err = proc.communicate(timeout=5)
            t.join(timeout=2.0)
            self.assertEqual(proc.returncode, 13, err)
            self.assertEqual(ack_holder, [b"\x00"])

    def test_gui_and_tty_launchers_bind_approval_end_to_end(self) -> None:
        primary = generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_file = root / "authorized.pub"
            pub_file.write_text(f"{primary.public_b64()} primary\n", encoding="utf-8")
            sock_dir = root / "socks"
            sock_dir.mkdir(mode=0o700)
            fake_bin = root / "bin"
            fake_bin.mkdir()

            # Mock `sudo` that invokes real backend/keyhole-elevate in non-root test mode
            mock_sudo = fake_bin / "sudo"
            mock_sudo.write_text(
                "#!/usr/bin/python3\n"
                "import os, sys\n"
                "# argv: sudo -n <elevate_bin> --auth-sock <sock> --session-id <sid>\n"
                "args = sys.argv[1:]\n"
                "if args and args[0] == '-n':\n"
                "    args = args[1:]\n"
                f"os.execv(args[0], args + ['--test-authorized-pub', {str(pub_file)!r}, '--test-sock-dir', {str(sock_dir)!r}])\n",
                encoding="utf-8",
            )
            os.chmod(mock_sudo, stat.S_IRWXU)

            # Mock standalone terminal (`mockterm -e <cmd...>`)
            mock_term = fake_bin / "mockterm"
            mock_term.write_text(
                "#!/usr/bin/python3\n"
                "import subprocess, sys\n"
                "args = sys.argv[1:]\n"
                "if args and args[0] == '-e':\n"
                "    args = args[1:]\n"
                "raise SystemExit(subprocess.call(args))\n",
                encoding="utf-8",
            )
            os.chmod(mock_term, stat.S_IRWXU)

            with (
                mock.patch.dict(os.environ, {"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}),
                mock.patch("keyhole_core.elevate_client.runtime_dir", return_value=sock_dir),
            ):
                # 1. GUI path: launch_superuser_terminal binds terminal PID + session_id
                ok_gui, msg_gui = launch_superuser_terminal(
                    primary.private_bytes,
                    terminal_cmd="mockterm",
                    elevate_binary=str(ELEVATE_BIN),
                    expected_peer_uid=os.getuid(),
                )
                self.assertTrue(ok_gui, msg_gui)

                # 2. TTY recovery path: run_tty_recovery binds sudo PID + session_id
                rc_tty = run_tty_recovery(
                    primary.private_bytes,
                    elevate_binary=str(ELEVATE_BIN),
                    expected_peer_uid=os.getuid(),
                )
                self.assertEqual(rc_tty, 0)

    def test_self_test_is_refused_under_sudo_uid(self) -> None:
        env = os.environ.copy()
        env["SUDO_UID"] = "1000"
        proc = subprocess.run(
            [
                str(ELEVATE_BIN),
                "--self-test",
                "--auth-sock",
                "/tmp/does-not-matter.sock",
                "--session-id",
                "00" * 32,
                "--self-test-pub",
                "/tmp/does-not-matter.pub",
                "--self-test-sock-dir",
                "/tmp",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not permitted via sudo", proc.stderr.lower())


if __name__ == "__main__":
    unittest.main()
