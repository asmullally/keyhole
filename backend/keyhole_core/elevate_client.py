"""One-shot Unix socket Ed25519 signer (with 1-byte ACK verification) & terminal launcher."""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import threading
from pathlib import Path
from typing import Callable

from .config import runtime_dir
from .crypto import sign_challenge

ELEVATE_BINARY = "/usr/local/bin/keyhole-elevate"
AUTHORIZED_PUB_PATH = Path("/etc/keyhole/authorized.pub")

ACK_OK = b"\x01"
ACK_FAIL = b"\x00"


def is_privilege_helper_installed() -> bool:
    return Path(ELEVATE_BINARY).is_file() and AUTHORIZED_PUB_PATH.is_file()


def are_vault_keys_authorized(primary_public_b64: str) -> bool:
    """Return True if primary_public_b64 is currently present in /etc/keyhole/authorized.pub."""
    if not primary_public_b64 or not AUTHORIZED_PUB_PATH.is_file():
        return False
    try:
        for line in AUTHORIZED_PUB_PATH.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.split()[0] == primary_public_b64.strip():
                return True
    except OSError:
        return False
    return False


class OneShotSignerServer:
    """Listens on a 0600 Unix socket, signs one 32-byte nonce, awaits 1-byte ACK, and zeroizes key."""

    def __init__(self, private_key_bytes: bytes, sock_dir: Path | None = None, timeout: float = 15.0):
        self._key_buf = bytearray(private_key_bytes)
        self._sock_dir = sock_dir or runtime_dir()
        self._timeout = timeout
        self.sock_path = self._sock_dir / f"auth-{secrets.token_hex(12)}.sock"
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.verified = False
        self.error: str | None = None

    def start(self) -> Path:
        if self.sock_path.exists():
            self.sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.settimeout(self._timeout)
        old_umask = os.umask(0o177)
        try:
            srv.bind(str(self.sock_path))
        finally:
            os.umask(old_umask)
        os.chmod(self.sock_path, 0o600)
        srv.listen(1)
        self._server = srv
        self._thread = threading.Thread(target=self._serve_once, daemon=True)
        self._thread.start()
        return self.sock_path

    def _zeroize(self) -> None:
        for i in range(len(self._key_buf)):
            self._key_buf[i] = 0

    def _cleanup_socket(self) -> None:
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        try:
            if self.sock_path.exists():
                self.sock_path.unlink()
        except OSError:
            pass

    def _serve_once(self) -> None:
        try:
            assert self._server is not None
            conn, _ = self._server.accept()
            with conn:
                conn.settimeout(5.0)
                nonce = b""
                while len(nonce) < 32:
                    chunk = conn.recv(32 - len(nonce))
                    if not chunk:
                        raise RuntimeError("Client closed before sending 32-byte challenge")
                    nonce += chunk
                sig = sign_challenge(bytes(self._key_buf), nonce)
                conn.sendall(sig)
                # Wait for verifier's 1-byte ACK/NACK so we never falsely report success.
                ack = conn.recv(1)
                if ack == ACK_OK:
                    self.verified = True
                elif ack == ACK_FAIL:
                    self.error = "Signature rejected by keyhole-elevate (re-authorize your root keys)"
                else:
                    self.error = "Verifier closed connection without acknowledging signature"
        except Exception as exc:  # noqa: BLE001
            self.error = str(exc)
        finally:
            self._zeroize()
            self._cleanup_socket()

    def wait(self, timeout: float | None = None) -> bool:
        if self._thread is not None:
            self._thread.join(timeout=timeout if timeout is not None else self._timeout + 1.0)
        self._zeroize()
        self._cleanup_socket()
        return self.verified


def _resolve_terminal_argv(terminal_cmd: str, inner_cmd: list[str]) -> list[str]:
    if shutil.which(terminal_cmd):
        return [terminal_cmd, "-e", *inner_cmd]
    for fallback in ("xdg-terminal-exec", "foot", "alacritty", "kitty", "ghostty"):
        if shutil.which(fallback):
            return [fallback, "-e", *inner_cmd]
    raise FileNotFoundError(
        "No supported terminal emulator found (tried xdg-terminal-exec, foot, alacritty, kitty, ghostty)"
    )


def launch_superuser_terminal(
    private_key_bytes: bytes,
    *,
    terminal_cmd: str = "xdg-terminal-exec",
    elevate_binary: str = ELEVATE_BINARY,
    wait_for_handshake: bool = True,
) -> tuple[bool, str]:
    """Spawn a new terminal running a root shell via one-shot Ed25519 challenge-response."""
    if not Path(elevate_binary).is_file():
        return (
            False,
            f"Privilege helper not installed at {elevate_binary}. Authorize root keys first.",
        )

    signer = OneShotSignerServer(private_key_bytes, timeout=15.0)
    sock_path = signer.start()

    inner_cmd = ["sudo", "-n", elevate_binary, "--auth-sock", str(sock_path)]
    argv = _resolve_terminal_argv(terminal_cmd, inner_cmd)

    try:
        subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        signer._zeroize()
        signer._cleanup_socket()
        return False, f"Failed to launch terminal: {exc}"

    if not wait_for_handshake:
        return True, "Superuser terminal launched"

    ok = signer.wait(timeout=16.0)
    if ok:
        return True, "Keyhole verified and superuser shell opened"
    return False, signer.error or "Timed out waiting for keyhole-elevate handshake"


def run_tty_recovery(
    private_key_bytes: bytes,
    *,
    elevate_binary: str = ELEVATE_BINARY,
    exec_fn: Callable[[list[str]], int] | None = None,
) -> int:
    """Run sudo keyhole-elevate directly in the current TTY (works without Hyprland/GUI)."""
    if not Path(elevate_binary).is_file():
        raise FileNotFoundError(
            f"Privilege helper not installed at {elevate_binary}. Run setup-privilege.sh first."
        )
    signer = OneShotSignerServer(private_key_bytes, timeout=15.0)
    sock_path = signer.start()
    cmd = ["sudo", "-n", elevate_binary, "--auth-sock", str(sock_path)]
    try:
        if exec_fn is not None:
            return exec_fn(cmd)
        proc = subprocess.run(cmd, check=False)
        return proc.returncode
    finally:
        signer.wait(timeout=1.0)
