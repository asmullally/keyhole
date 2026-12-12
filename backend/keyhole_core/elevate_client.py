"""End-to-end authenticated, invocation-bound Unix socket Ed25519 signer & terminal launcher."""

from __future__ import annotations

import hmac
import os
import secrets
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from .config import runtime_dir
from .crypto import build_elevate_transcript, sign_elevate_transcript

ELEVATE_BINARY = "/usr/local/bin/keyhole-elevate"
AUTHORIZED_PUB_PATH = Path("/etc/keyhole/authorized.pub")
ELEVATE_PROTOCOL_VERSION = 2

SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
ACK_OK = b"\x01"
ACK_FAIL = b"\x00"
MAX_REJECTED_PEERS = 8
MAX_ANCESTRY_HOPS = 16


def is_privilege_helper_installed() -> bool:
    return Path(ELEVATE_BINARY).is_file() and AUTHORIZED_PUB_PATH.is_file()


def get_installed_elevate_protocol_version(elevate_binary: str = ELEVATE_BINARY) -> int | None:
    """Return the integer handshake protocol version of elevate_binary, or None if legacy/broken."""
    if not Path(elevate_binary).is_file():
        return None
    try:
        proc = subprocess.run(
            ["/usr/bin/python3", "-I", elevate_binary, "--protocol-version"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        if proc.returncode != 0:
            return None
        return int(proc.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def is_privilege_helper_compatible(elevate_binary: str = ELEVATE_BINARY) -> bool:
    return get_installed_elevate_protocol_version(elevate_binary) == ELEVATE_PROTOCOL_VERSION


def are_vault_keys_authorized(
    primary_public_b64: str,
    recovery_public_b64: str = "",
    *,
    authorized_pub_path: Path = AUTHORIZED_PUB_PATH,
) -> bool:
    """Return True if primary (and recovery, if given) keys are present in authorized.pub."""
    if not primary_public_b64 or not authorized_pub_path.is_file():
        return False
    primary_want = primary_public_b64.strip()
    recovery_want = recovery_public_b64.strip()
    has_primary = False
    has_recovery = not bool(recovery_want)
    try:
        for line in authorized_pub_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            key_tok = parts[0]
            tag = parts[1].lower() if len(parts) > 1 else ""
            if key_tok == primary_want and tag != "recovery":
                has_primary = True
            if recovery_want and key_tok == recovery_want and tag == "recovery":
                has_recovery = True
    except OSError:
        return False
    return has_primary and has_recovery


def _read_proc_ppid_and_starttime(pid: int) -> tuple[int, int] | None:
    """Return (ppid, starttime_ticks) from /proc/<pid>/stat, or None if unavailable."""
    if pid <= 0:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) <= 19:
        return None
    try:
        return int(fields[1]), int(fields[19])
    except ValueError:
        return None


def _is_pid_bound_to_ancestor(
    peer_pid: int,
    expected_ancestor_pid: int,
    expected_ancestor_starttime: int,
) -> bool:
    """Verify peer_pid is expected_ancestor_pid or a verified descendant with non-reused start time."""
    if peer_pid <= 0 or expected_ancestor_pid <= 0:
        return False
    cur_pid = peer_pid
    prev_start: int | None = None
    visited: set[int] = set()
    for _ in range(MAX_ANCESTRY_HOPS):
        if cur_pid in visited:
            return False
        visited.add(cur_pid)
        info = _read_proc_ppid_and_starttime(cur_pid)
        if info is None:
            return False
        ppid, starttime = info
        if prev_start is not None and starttime > prev_start:
            # Ancestor cannot have started after its child (indicates PID reuse).
            return False
        if cur_pid == expected_ancestor_pid:
            return starttime == expected_ancestor_starttime
        if starttime < expected_ancestor_starttime:
            return False
        if ppid <= 1:
            return False
        prev_start = starttime
        cur_pid = ppid
    return False


class OneShotSignerServer:
    """Listens on a 0600 Unix socket and signs ONE invocation-bound elevation handshake.

    Security invariants before ANY Ed25519 signature is returned:
    1. Peer UID from kernel SO_PEERCRED must equal expected_peer_uid (0 = root in production).
    2. Peer PID from kernel SO_PEERCRED must be the bound authorized ancestor PID or a
       verified descendant with matching kernel start time (defeats rogue sudo races & PID reuse).
    3. Peer must present the exact 32-byte per-invocation session_id.
    4. The signature itself binds (session_id, peer_uid, peer_pid, signer_uid, nonce).
    5. Private key buffer is zeroized and socket unlinked immediately after one valid attempt.
    """

    def __init__(
        self,
        private_key_bytes: bytes,
        sock_dir: Path | None = None,
        timeout: float = 15.0,
        *,
        expected_peer_uid: int = 0,
    ):
        self._key_buf = bytearray(private_key_bytes)
        self._sock_dir = sock_dir or runtime_dir()
        self._timeout = timeout
        self._expected_peer_uid = expected_peer_uid
        self.session_id = secrets.token_bytes(32)
        self.sock_path = self._sock_dir / f"auth-{secrets.token_hex(12)}.sock"
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._binding_ready = threading.Event()
        self._expected_ancestor_pid: int | None = None
        self._expected_ancestor_starttime: int | None = None
        self._aborted = False
        self.verified = False
        self.rejected_peers = 0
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
        srv.listen(4)
        self._server = srv
        self._thread = threading.Thread(target=self._serve_once, daemon=True)
        self._thread.start()
        return self.sock_path

    def bind_ancestor_pid(self, pid: int) -> bool:
        """Bind this one-shot approval strictly to `pid` (and its descendants)."""
        info = _read_proc_ppid_and_starttime(pid)
        if info is None:
            self.abort(f"Cannot inspect authorized elevation process PID {pid}")
            return False
        self._expected_ancestor_pid = pid
        self._expected_ancestor_starttime = info[1]
        self._binding_ready.set()
        return True

    def abort(self, reason: str = "Elevation cancelled") -> None:
        self._aborted = True
        if not self.verified and not self.error:
            self.error = reason
        self._binding_ready.set()
        self._zeroize()
        self._cleanup_socket()

    def _zeroize(self) -> None:
        for i in range(len(self._key_buf)):
            self._key_buf[i] = 0

    def _cleanup_socket(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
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

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise RuntimeError(f"Client closed before sending {n}-byte handshake payload")
            buf += chunk
        return buf

    def _reject_conn(self, conn: socket.socket) -> None:
        self.rejected_peers += 1
        try:
            conn.settimeout(0.5)
            conn.sendall(ACK_FAIL)
        except OSError:
            pass

    def _serve_once(self) -> None:
        deadline = time.monotonic() + self._timeout
        try:
            assert self._server is not None
            if not self._binding_ready.wait(timeout=self._timeout):
                raise RuntimeError("Timed out waiting for elevation process binding")
            if self._aborted or self._expected_ancestor_pid is None or self._expected_ancestor_starttime is None:
                if not self.error:
                    self.error = "Elevation approval aborted before process binding"
                return

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out waiting for bound keyhole-elevate peer")
                self._server.settimeout(remaining)
                conn, _ = self._server.accept()
                with conn:
                    creds = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
                    peer_pid, peer_uid, _peer_gid = struct.unpack("3i", creds)

                    # 1. Authenticate peer UID via kernel SO_PEERCRED (root=0 in production).
                    if peer_uid != self._expected_peer_uid:
                        self._reject_conn(conn)
                        if self.rejected_peers >= MAX_REJECTED_PEERS:
                            raise PermissionError(
                                f"Rejected {self.rejected_peers} unauthorized peer connections"
                            )
                        continue

                    # 2. Authenticate peer PID ancestry & start time against the authorized process.
                    if not _is_pid_bound_to_ancestor(
                        peer_pid,
                        self._expected_ancestor_pid,
                        self._expected_ancestor_starttime,
                    ):
                        self._reject_conn(conn)
                        if self.rejected_peers >= MAX_REJECTED_PEERS:
                            raise PermissionError(
                                f"Rejected {self.rejected_peers} unbound elevation process connections"
                            )
                        continue

                    # 3. Verify per-invocation 32-byte session_id before signing.
                    conn.settimeout(min(5.0, max(0.5, deadline - time.monotonic())))
                    try:
                        payload = self._recv_exact(conn, 64)
                    except (OSError, RuntimeError):
                        self._reject_conn(conn)
                        if self.rejected_peers >= MAX_REJECTED_PEERS:
                            raise
                        continue

                    client_session_id, nonce = payload[:32], payload[32:]
                    if not hmac.compare_digest(client_session_id, self.session_id):
                        self._reject_conn(conn)
                        if self.rejected_peers >= MAX_REJECTED_PEERS:
                            raise PermissionError("Session binding ID mismatch")
                        continue

                    # 4. Sign transcript bound end-to-end to (session_id, peer_uid, peer_pid, signer_uid, nonce).
                    transcript = build_elevate_transcript(
                        session_id=self.session_id,
                        peer_uid=peer_uid,
                        peer_pid=peer_pid,
                        signer_uid=os.getuid(),
                        nonce=nonce,
                    )
                    sig = sign_elevate_transcript(bytes(self._key_buf), transcript)
                    conn.sendall(sig)

                    # 5. Wait for verifier's 1-byte ACK/NACK so we never falsely report success.
                    ack = conn.recv(1)
                    if ack == ACK_OK:
                        self.verified = True
                    elif ack == ACK_FAIL:
                        self.error = "Signature rejected by keyhole-elevate (re-authorize your root keys)"
                    else:
                        self.error = "Verifier closed connection without acknowledging signature"
                    return
        except Exception as exc:  # noqa: BLE001
            if not self.error:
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


def _resolve_standalone_terminal_argv(terminal_bin: str, inner_cmd: list[str]) -> list[str]:
    """Build argv that spawns a dedicated child terminal process (never a remote daemon)."""
    name = Path(terminal_bin).name.lower()
    if name == "ghostty":
        return [terminal_bin, "--gtk-single-instance=false", "-e", *inner_cmd]
    if name == "wezterm":
        return [terminal_bin, "start", "--always-new-process", "--", *inner_cmd]
    if name == "footclient" and shutil.which("foot"):
        return ["foot", "-e", *inner_cmd]
    return [terminal_bin, "-e", *inner_cmd]


def _resolve_terminal_argv(terminal_cmd: str, inner_cmd: list[str]) -> list[str]:
    if terminal_cmd == "xdg-terminal-exec" and shutil.which("xdg-terminal-exec"):
        try:
            probe = subprocess.run(
                ["xdg-terminal-exec", "--print-cmd"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            resolved_line = probe.stdout.strip().splitlines()[0].strip() if probe.stdout.strip() else ""
            if probe.returncode == 0 and resolved_line:
                resolved_bin = resolved_line.split()[0]
                if shutil.which(resolved_bin):
                    return _resolve_standalone_terminal_argv(resolved_bin, inner_cmd)
        except (OSError, subprocess.SubprocessError):
            pass
        return ["xdg-terminal-exec", "-e", *inner_cmd]
    if shutil.which(terminal_cmd):
        return _resolve_standalone_terminal_argv(terminal_cmd, inner_cmd)
    for fallback in ("foot", "alacritty", "kitty", "ghostty", "xdg-terminal-exec"):
        if shutil.which(fallback):
            return _resolve_standalone_terminal_argv(fallback, inner_cmd)
    raise FileNotFoundError(
        "No supported terminal emulator found (tried xdg-terminal-exec, foot, alacritty, kitty, ghostty)"
    )


def launch_superuser_terminal(
    private_key_bytes: bytes,
    *,
    terminal_cmd: str = "xdg-terminal-exec",
    elevate_binary: str = ELEVATE_BINARY,
    wait_for_handshake: bool = True,
    expected_peer_uid: int = 0,
) -> tuple[bool, str]:
    """Spawn a dedicated terminal running a root shell via bound Ed25519 challenge-response."""
    if not Path(elevate_binary).is_file():
        return (
            False,
            f"Privilege helper not installed at {elevate_binary}. Authorize root keys first.",
        )
    if not is_privilege_helper_compatible(elevate_binary):
        return (
            False,
            f"Installed {elevate_binary} is outdated (protocol mismatch). Re-authorize root keys to upgrade verifier and recovery CLI together.",
        )

    signer = OneShotSignerServer(
        private_key_bytes,
        timeout=15.0,
        expected_peer_uid=expected_peer_uid,
    )
    sock_path = signer.start()

    inner_cmd = [
        "sudo",
        "-n",
        elevate_binary,
        "--auth-sock",
        str(sock_path),
        "--session-id",
        signer.session_id.hex(),
    ]
    try:
        argv = _resolve_terminal_argv(terminal_cmd, inner_cmd)
    except FileNotFoundError as exc:
        signer.abort(str(exc))
        return False, str(exc)

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        signer.abort(f"Failed to launch terminal: {exc}")
        return False, f"Failed to launch terminal: {exc}"

    if not signer.bind_ancestor_pid(proc.pid):
        return False, signer.error or "Failed to bind elevation approval to terminal process"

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
    expected_peer_uid: int = 0,
) -> int:
    """Run sudo keyhole-elevate directly in the current TTY with bound invocation approval."""
    if not Path(elevate_binary).is_file():
        raise FileNotFoundError(
            f"Privilege helper not installed at {elevate_binary}. Run setup-privilege.sh first."
        )
    signer = OneShotSignerServer(
        private_key_bytes,
        timeout=15.0,
        expected_peer_uid=expected_peer_uid,
    )
    sock_path = signer.start()
    cmd = [
        "sudo",
        "-n",
        elevate_binary,
        "--auth-sock",
        str(sock_path),
        "--session-id",
        signer.session_id.hex(),
    ]
    try:
        if exec_fn is not None:
            if not signer.bind_ancestor_pid(os.getpid()):
                return 1
            return exec_fn(cmd)
        proc = subprocess.Popen(cmd)
        if not signer.bind_ancestor_pid(proc.pid):
            proc.terminate()
            proc.wait(timeout=2.0)
            return 1
        return proc.wait()
    finally:
        if not signer.verified:
            signer.abort("TTY recovery process exited before elevation handshake completed")
        signer.wait(timeout=1.0)
