"""Isolated privileged file, durability, key, and dropped-credential user-vault helpers.

Invoked by setup-privilege.sh under `/usr/bin/python3 -I -B`.
User-vault operations permanently drop root credentials (supplementary groups,
real/effective/saved GID and UID) before opening any user-owned directory, then
operate exclusively via verified `dir_fd` handles with `O_CREAT | O_EXCL | O_NOFOLLOW`
and random temporary names.
"""

from __future__ import annotations

import base64
import json
import os
import pwd
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
ODIR = getattr(os, "O_DIRECTORY", 0)
MAX_VAULT_BYTES = 1048576


def fsync_dir(p: Path) -> None:
    fd = os.open(str(p), os.O_RDONLY | ODIR | NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_file(p: Path) -> None:
    fd = os.open(str(p), os.O_RDONLY | NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_regular(
    path_or_name: str,
    *,
    dir_fd: int | None = None,
    expected_uid: int | None = None,
    max_bytes: int = MAX_VAULT_BYTES,
) -> bytes:
    kw = {"dir_fd": dir_fd} if dir_fd is not None else {}
    sfd = os.open(path_or_name, os.O_RDONLY | NOFOLLOW, **kw)
    try:
        st = os.fstat(sfd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path_or_name}")
        if expected_uid is not None and st.st_uid != expected_uid:
            raise PermissionError(f"File {path_or_name} owned by uid {st.st_uid}, expected {expected_uid}")
        if max_bytes > 0 and st.st_size > max_bytes:
            raise ValueError(f"File exceeds size limit: {path_or_name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(sfd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes > 0 and total > max_bytes:
                raise ValueError(f"File exceeds size limit: {path_or_name}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(sfd)


def drop_to_user(uid: int, gid: int) -> None:
    """Permanently drop root credentials to target (uid, gid) before touching user paths."""
    if os.geteuid() == 0:
        if uid <= 0:
            raise PermissionError(f"Refusing user vault operation as uid {uid}")
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
            raise PermissionError("Failed to drop privileges to target user")
    elif uid != os.getuid():
        raise PermissionError(f"Unprivileged uid mismatch: expected {uid}, got {os.getuid()}")


def open_verified_dir(dir_path: Path, expected_uid: int | None) -> int:
    dfd = os.open(str(dir_path), os.O_RDONLY | ODIR | NOFOLLOW)
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"Not a directory: {dir_path}")
        if (st.st_mode & 0o022) != 0:
            raise PermissionError(f"Refusing group/world-writable directory: {dir_path}")
        if expected_uid is not None and st.st_uid != expected_uid:
            raise PermissionError(f"Directory {dir_path} owned by uid {st.st_uid}, expected {expected_uid}")
        return dfd
    except Exception:
        os.close(dfd)
        raise


def open_verified_user_dir(dir_path: Path, expected_uid: int) -> int:
    """Open user vault directory without following symlinks and verify ownership/mode.

    When dir_path lies inside the user's home directory, every path component from
    home down to dir_path is opened component-by-component with O_NOFOLLOW | O_DIRECTORY
    and verified to be owned by expected_uid and neither group- nor world-writable.
    """
    try:
        home = Path(pwd.getpwuid(expected_uid).pw_dir)
        rel = dir_path.relative_to(home)
    except (KeyError, ValueError):
        return open_verified_dir(dir_path, expected_uid)

    cur = open_verified_dir(home, expected_uid)
    try:
        for part in rel.parts:
            nxt = os.open(part, os.O_RDONLY | ODIR | NOFOLLOW, dir_fd=cur)
            os.close(cur)
            cur = nxt
            st = os.fstat(cur)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != expected_uid or (st.st_mode & 0o022) != 0:
                raise PermissionError(f"Unsafe vault path component '{part}' under {home}")
        return cur
    except Exception:
        os.close(cur)
        raise


def replace_in_dir(
    dfd: int,
    name: str,
    data: bytes,
    mode: int,
    expected_uid: int | None,
    *,
    chown_root: bool = False,
) -> None:
    """Create a random temporary file exclusively inside verified dfd, flush, and replace."""
    if not name or "/" in name or name in (".", ".."):
        raise ValueError(f"Invalid destination filename: {name!r}")
    try:
        est = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        est = None
    if est is not None:
        if not stat.S_ISREG(est.st_mode):
            raise ValueError(f"Refusing non-regular destination: {name}")
        if expected_uid is not None and est.st_uid != expected_uid:
            raise PermissionError(f"Destination {name} owned by uid {est.st_uid}, expected {expected_uid}")

    tmp = f".{name}.new.{secrets.token_hex(8)}"
    tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, mode, dir_fd=dfd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tfd, view[written:])
            if n <= 0:
                raise OSError(f"Short write installing {name}")
            written += n
        os.fchmod(tfd, mode)
        if chown_root and os.geteuid() == 0:
            os.fchown(tfd, 0, 0)
        os.fsync(tfd)
    except Exception:
        os.close(tfd)
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise
    os.close(tfd)

    try:
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except Exception:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise
    os.fsync(dfd)


def parse_keys(pub_path: Path) -> list[tuple[str, str]]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    out: list[tuple[str, str]] = []
    for raw in read_regular(str(pub_path), max_bytes=MAX_VAULT_BYTES).decode("utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        tok = parts[0]
        Ed25519PublicKey.from_public_bytes(base64.b64decode(tok))
        tag = parts[1].lower() if len(parts) > 1 else "primary"
        out.append((tok, tag))
    return out


def atomic_install_root(mode: int, src: Path, dst: Path) -> None:
    """Install a root-owned system file into a verified root-owned directory."""
    exp_uid = 0 if os.geteuid() == 0 else None
    data = read_regular(str(src), max_bytes=0)
    dfd = open_verified_dir(dst.parent, exp_uid)
    try:
        replace_in_dir(dfd, dst.name, data, mode, exp_uid, chown_root=True)
    finally:
        os.close(dfd)


def user_promote_vault(src_path: str, dst_path: str, uid: int, gid: int, *, is_root_backup: bool) -> None:
    """Atomically promote or restore a user's vault.enc strictly under dropped user credentials."""
    src = Path(os.path.abspath(src_path))
    dst = Path(os.path.abspath(dst_path))
    if is_root_backup:
        data = read_regular(str(src), expected_uid=(0 if os.geteuid() == 0 else None), max_bytes=MAX_VAULT_BYTES)
        drop_to_user(uid, gid)
        dfd = open_verified_user_dir(dst.parent, uid)
        try:
            replace_in_dir(dfd, dst.name, data, 0o600, uid)
        finally:
            os.close(dfd)
    else:
        drop_to_user(uid, gid)
        if src.parent != dst.parent:
            raise ValueError("Pending vault must reside in destination vault directory")
        dfd = open_verified_user_dir(dst.parent, uid)
        try:
            data = read_regular(src.name, dir_fd=dfd, expected_uid=uid, max_bytes=MAX_VAULT_BYTES)
            replace_in_dir(dfd, dst.name, data, 0o600, uid)
        finally:
            os.close(dfd)


def user_read_vault(vault_path: str, uid: int, gid: int) -> bytes:
    """Read a user's vault file strictly under dropped user credentials."""
    p = Path(os.path.abspath(vault_path))
    drop_to_user(uid, gid)
    dfd = open_verified_user_dir(p.parent, uid)
    try:
        return read_regular(p.name, dir_fd=dfd, expected_uid=uid, max_bytes=MAX_VAULT_BYTES)
    finally:
        os.close(dfd)


def user_unlink_vault(file_path: str, uid: int, gid: int) -> None:
    """Remove a user-owned regular file inside the verified vault directory under dropped credentials."""
    p = Path(os.path.abspath(file_path))
    drop_to_user(uid, gid)
    dfd = open_verified_user_dir(p.parent, uid)
    try:
        try:
            st = os.lstat(p.name, dir_fd=dfd)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
            raise PermissionError(f"Refusing to remove non-regular or foreign file: {p}")
        os.unlink(p.name, dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(dfd)


def fsync_tree(root: Path) -> None:
    if root.is_symlink() or not root.is_dir():
        raise OSError(f"Not a non-symlink directory: {root}")

    def _raise(exc: OSError) -> None:
        raise exc

    for dirpath, _d, filenames in os.walk(str(root), topdown=False, followlinks=False, onerror=_raise):
        cur = Path(dirpath)
        for fn in filenames:
            fp = cur / fn
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                raise OSError(f"Unexpected symlink in durable tree: {fp}")
            if stat.S_ISREG(st.st_mode):
                fsync_file(fp)
        fsync_dir(cur)
    fsync_dir(root.parent)


def validate_vault_match(pub_path: Path, vault_path: str, uid: int | None = None, gid: int | None = None) -> int:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    keys = parse_keys(pub_path)
    if uid is not None and gid is not None:
        raw = user_read_vault(vault_path, uid, gid)
    else:
        raw = read_regular(vault_path, max_bytes=MAX_VAULT_BYTES)
    vault = json.loads(raw.decode("utf-8"))
    if not isinstance(vault, dict) or vault.get("version") != 1:
        sys.stderr.write(f"Recovery check failed: invalid or unsupported vault format at {vault_path}\n")
        return 1
    wp = str(vault.get("primary_public_b64", "")).strip()
    wr = str(vault.get("recovery_public_b64", "")).strip()
    if not wp or not wr:
        sys.stderr.write(f"Recovery check failed: vault {vault_path} is missing primary or recovery public keys\n")
        return 1
    Ed25519PublicKey.from_public_bytes(base64.b64decode(wp))
    Ed25519PublicKey.from_public_bytes(base64.b64decode(wr))
    fp = any(k == wp and t != "recovery" for k, t in keys)
    fr = any(k == wr and t == "recovery" for k, t in keys)
    if not (fp and fr):
        sys.stderr.write(
            f"Recovery check failed: installed keys in {pub_path} do not match current recovery vault {vault_path} "
            f"(primary_match={fp}, recovery_match={fr})\n"
        )
        return 1
    return 0


def verify_handshake(elevate_bin: str, lib_dir: str) -> int:
    sys.path.insert(0, lib_dir)
    from keyhole_core.crypto import generate_ed25519_keypair
    from keyhole_core.elevate_client import ELEVATE_PROTOCOL_VERSION, OneShotSignerServer
    from keyhole_core.vault import authorized_pub_contents

    vp = subprocess.run(
        ["/usr/bin/python3", "-IB", elevate_bin, "--protocol-version"],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if vp.returncode != 0 or vp.stdout.strip() != str(ELEVATE_PROTOCOL_VERSION):
        sys.stderr.write(
            f"Compatibility check failed: verifier protocol version mismatch "
            f"(got rc={vp.returncode} out={vp.stdout.strip()!r}, expected {ELEVATE_PROTOCOL_VERSION})\n"
        )
        return 1

    kp, rec = generate_ed25519_keypair(), generate_ed25519_keypair()
    with tempfile.TemporaryDirectory(prefix="keyhole-selftest-") as td:
        root = Path(td)
        os.chmod(root, 0o700)
        pub_file = root / "authorized.pub"
        pub_file.write_text(authorized_pub_contents(kp.public_b64(), rec.public_b64()), encoding="utf-8")
        os.chmod(pub_file, 0o600)
        sock_dir = root / "socks"
        sock_dir.mkdir(mode=0o700)
        signer = OneShotSignerServer(rec.private_bytes, sock_dir=sock_dir, timeout=5.0, expected_peer_uid=os.geteuid())
        sock_path = signer.start()
        env = os.environ.copy()
        env.pop("SUDO_UID", None)
        env.pop("SUDO_USER", None)
        proc = subprocess.Popen(
            [
                "/usr/bin/python3",
                "-IB",
                elevate_bin,
                "--self-test",
                "--auth-sock",
                str(sock_path),
                "--session-id",
                signer.session_id.hex(),
                "--self-test-pub",
                str(pub_file),
                "--self-test-sock-dir",
                str(sock_dir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        if not signer.bind_ancestor_pid(proc.pid):
            proc.terminate()
            proc.wait(timeout=2.0)
            sys.stderr.write(f"Compatibility check failed: {signer.error}\n")
            return 1
        out, err = proc.communicate(timeout=8.0)
        ok = signer.wait(timeout=3.0)
        if proc.returncode != 0 or "SELF_TEST_OK" not in out or not ok:
            sys.stderr.write(
                f"Compatibility check failed: handshake self-test failed "
                f"(rc={proc.returncode}, verified={ok}, err={err.strip() or signer.error})\n"
            )
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    op, args = argv[0], argv[1:]
    if op == "install_durable":
        atomic_install_root(int(args[0], 8), Path(args[1]), Path(args[2]))
    elif op == "user_promote_vault":
        user_promote_vault(args[0], args[1], int(args[2]), int(args[3]), is_root_backup=(args[4] == "1"))
    elif op == "user_read_vault":
        sys.stdout.buffer.write(user_read_vault(args[0], int(args[1]), int(args[2])))
    elif op == "user_unlink_vault":
        user_unlink_vault(args[0], int(args[1]), int(args[2]))
    elif op == "fsync_dir":
        fsync_dir(Path(args[0]))
    elif op == "fsync_tree":
        fsync_tree(Path(args[0]))
    elif op == "validate_pub":
        keys = parse_keys(Path(args[0]))
        if not (any(t != "recovery" for _, t in keys) and any(t == "recovery" for _, t in keys)):
            sys.stderr.write("Recovery check failed: authorized.pub must include both primary and recovery Ed25519 keys\n")
            return 1
    elif op == "validate_vault_match":
        uid = int(args[2]) if len(args) >= 4 and args[2] else None
        gid = int(args[3]) if len(args) >= 4 and args[3] else None
        return validate_vault_match(Path(args[0]), args[1], uid, gid)
    elif op == "build_union":
        seen: set[tuple[str, str]] = set()
        lines = ["# Keyhole transitional union authorized Ed25519 public keys (root-owned)"]
        for p in (Path(args[0]), Path(args[1])):
            if p.is_file() and not p.is_symlink():
                for k, t in parse_keys(p):
                    if (k, t) not in seen:
                        seen.add((k, t))
                        lines.append(f"{k} {t}")
        Path(args[2]).write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif op == "verify_handshake":
        return verify_handshake(args[0], args[1])
    else:
        raise ValueError(f"Unknown op: {op}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
