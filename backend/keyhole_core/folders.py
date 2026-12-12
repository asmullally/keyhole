"""Userspace encrypted folder vaults powered by gocryptfs + Keyhole cryptography.

Zero root privileges required. Each locked folder has:
  ~/.local/share/keyhole/folders/<slug>/
  ├── cipher/      # gocryptfs encrypted backing directory (AES-GCM / XChaCha20)
  └── vault.enc    # wraps the 256-bit gocryptfs master passphrase with BOTH:
                   #   1) Argon2id(canonical_game_sequence || user_passphrase)
                   #   2) Independent Offline Base32 Recovery Key
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from .config import FOLDERS_DIR, runtime_dir
from .crypto import (
    DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_LANES,
    DEFAULT_ARGON2_MEMORY_KB,
    decrypt_secret_vault,
    decrypt_secret_vault_with_recovery,
    encrypt_secret_vault,
    format_recovery_key,
)
from .protocol import Milestone, canonicalize_sequence

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")


def is_gocryptfs_available() -> bool:
    return shutil.which("gocryptfs") is not None and shutil.which("fusermount3") is not None


def _unescape_proc_mounts(field: str) -> str:
    return _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), field)


def _fsync_dir(dir_path: Path) -> None:
    """Flush directory entries to stable storage; propagates OSError on failure."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(str(dir_path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_file(file_path: Path) -> None:
    """Flush regular file contents to stable storage; propagates OSError on failure."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(file_path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _raise_walk_error(exc: OSError) -> None:
    raise exc


def _fsync_tree(root_dir: Path) -> None:
    """Recursively flush all regular files and directory entries under root_dir.

    Walks bottom-up without following symlinks so every file's backing data and
    every subdirectory's entries are durable before parent directories are flushed.
    Propagates directory enumeration, stat, open, and fsync errors so callers never
    discard source data after an incomplete durability check.
    """
    if root_dir.is_symlink() or not root_dir.is_dir():
        raise OSError(f"Cannot fsync missing or symlinked directory: {root_dir}")
    for dirpath, _dirnames, filenames in os.walk(
        str(root_dir),
        topdown=False,
        followlinks=False,
        onerror=_raise_walk_error,
    ):
        cur_dir = Path(dirpath)
        for fname in filenames:
            fpath = cur_dir / fname
            st = os.lstat(fpath)
            if stat.S_ISREG(st.st_mode):
                _fsync_file(fpath)
        _fsync_dir(cur_dir)
    _fsync_dir(root_dir.parent)


def _write_durable_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    """Atomically write JSON with full write + file and directory fsync."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    encoded = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write while writing {tmp}")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    tmp.replace(path)
    _fsync_dir(path.parent)


def _forbidden_roots() -> set[Path]:
    home = Path.home().resolve()
    return {
        Path("/"),
        Path("/etc"),
        Path("/usr"),
        Path("/var"),
        Path("/boot"),
        Path("/root"),
        Path("/bin"),
        Path("/lib"),
        Path("/opt"),
        Path("/tmp"),
        home,
        home / ".config",
        home / ".local",
        home / ".local" / "share",
        home / ".ssh",
        home / ".gnupg",
    }


def validate_folder_mount_path(raw_path: str) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("Folder path cannot be empty")
    expanded = Path(raw_path.strip()).expanduser()
    if expanded.is_symlink():
        raise ValueError("Refusing to lock a symlinked path")
    resolved = expanded.resolve()
    if resolved in _forbidden_roots():
        raise ValueError(f"Refusing to lock critical system or home directory: {resolved}")
    if resolved.exists() and not resolved.is_dir():
        raise ValueError(f"Path exists and is not a directory: {resolved}")
    keyhole_data = FOLDERS_DIR.resolve()
    if resolved == keyhole_data or resolved in keyhole_data.parents:
        raise ValueError("Refusing to lock Keyhole's own data directory")
    return resolved


def _read_proc_mounts(proc_mounts_path: Path = Path("/proc/mounts")) -> list[tuple[str, str, str]]:
    """Return list of (source, target, fstype) tuples from /proc/mounts."""
    entries: list[tuple[str, str, str]] = []
    try:
        for line in proc_mounts_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 3:
                entries.append(
                    (
                        _unescape_proc_mounts(parts[0]),
                        _unescape_proc_mounts(parts[1]),
                        parts[2],
                    )
                )
    except OSError:
        pass
    return entries


@dataclass(frozen=True)
class _MountInfoEntry:
    mount_id: int
    parent_id: int
    dev_id: str
    mount_point: str
    fstype: str
    source: str


def _read_mountinfo(mountinfo_path: Path = Path("/proc/self/mountinfo")) -> list[_MountInfoEntry]:
    """Parse /proc/self/mountinfo entries in kernel order."""
    entries: list[_MountInfoEntry] = []
    try:
        lines = mountinfo_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return entries
    for line in lines:
        parts = line.split(" ")
        if len(parts) < 10:
            continue
        try:
            sep = parts.index("-")
        except ValueError:
            continue
        if sep < 6 or len(parts) < sep + 3:
            continue
        try:
            mount_id = int(parts[0])
            parent_id = int(parts[1])
        except ValueError:
            continue
        entries.append(
            _MountInfoEntry(
                mount_id=mount_id,
                parent_id=parent_id,
                dev_id=parts[2],
                mount_point=_unescape_proc_mounts(parts[4]),
                fstype=parts[sep + 1],
                source=_unescape_proc_mounts(parts[sep + 2]),
            )
        )
    return entries


def _same_mount_source(src: str, expected_source: str) -> bool:
    try:
        if str(Path(src).resolve()) == expected_source:
            return True
    except OSError:
        pass
    return src == expected_source


def is_path_mounted(mount_path: Path, *, proc_mounts_path: Path = Path("/proc/mounts")) -> bool:
    """Return True if *any* filesystem is mounted at mount_path."""
    target = str(mount_path.resolve())
    for _src, mp, _fstype in _read_proc_mounts(proc_mounts_path):
        if mp == target:
            return True
    return False


def is_vault_mounted(
    mount_path: Path,
    cipher_dir: Path,
    *,
    proc_mounts_path: Path = Path("/proc/mounts"),
    mountinfo_path: Path | None = None,
) -> bool:
    """Return True ONLY if the active (topmost) mount exposed at mount_path is
    a fuse.gocryptfs mount backed by cipher_dir.

    Handles stacked mounts and ancestor overmounts:
    - When reading /proc/self/mountinfo (default when proc_mounts_path is /proc/mounts,
      or when mountinfo_path is explicitly provided), selects the topmost un-obscured
      mount entry at mount_path AND verifies its major:minor device ID matches
      os.stat(mount_path).st_dev.
    - When reading a custom /proc/mounts file (e.g. unit tests), inspects ONLY the
      last (topmost) entry for mount_path rather than accepting any obscured entry.
    """
    if mount_path.is_symlink() or not mount_path.exists():
        return False

    target = str(mount_path.resolve())
    expected_source = str(cipher_dir.resolve())

    use_mountinfo = mountinfo_path is not None or proc_mounts_path == Path("/proc/mounts")
    if use_mountinfo:
        mi_path = mountinfo_path if mountinfo_path is not None else Path("/proc/self/mountinfo")
        entries = _read_mountinfo(mi_path)
        if entries:
            matching = [e for e in entries if e.mount_point == target]
            if not matching:
                return False
            # Any entry at `target` whose mount_id is the parent_id of another entry at `target`
            # is obscured by a stacked mount directly on top of it.
            obscured_ids = {e.parent_id for e in matching}
            topmost = [e for e in matching if e.mount_id not in obscured_ids]
            active = topmost[-1] if topmost else matching[-1]
            try:
                st = os.stat(mount_path)
            except OSError:
                return False
            actual_dev = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
            if active.dev_id != actual_dev:
                return False
            return active.fstype == "fuse.gocryptfs" and _same_mount_source(active.source, expected_source)
        if mountinfo_path is not None:
            return False

    # Fallback (or explicit proc_mounts_path): inspect ONLY the topmost (last) mount at target.
    matching_proc = [entry for entry in _read_proc_mounts(proc_mounts_path) if entry[1] == target]
    if not matching_proc:
        return False
    src, _mp, fstype = matching_proc[-1]
    return fstype == "fuse.gocryptfs" and _same_mount_source(src, expected_source)


def _make_slug(name: str, folders_dir: Path) -> str:
    base = _SLUG_RE.sub("-", name.strip().lower()).strip("-") or "vault"
    base = base[:36]
    candidate = base
    n = 2
    while (folders_dir / candidate).exists():
        candidate = f"{base}-{n}"
        n += 1
    return candidate


def _run_gocryptfs_init(cipher_dir: Path, master_pass: str) -> None:
    cipher_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cipher_dir, 0o700)
    proc = subprocess.run(
        ["gocryptfs", "-q", "-init", "-passfile", "/dev/stdin", str(cipher_dir)],
        input=master_pass + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gocryptfs init failed: {proc.stderr.strip() or proc.stdout.strip()}")


def _run_gocryptfs_mount(cipher_dir: Path, mount_path: Path, master_pass: str) -> None:
    mount_path.mkdir(parents=True, exist_ok=True)
    os.chmod(mount_path, 0o700)
    proc = subprocess.run(
        ["gocryptfs", "-q", "-passfile", "/dev/stdin", str(cipher_dir), str(mount_path)],
        input=master_pass + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gocryptfs mount failed: {proc.stderr.strip() or proc.stdout.strip()}")


def _run_fusermount_unmount(mount_path: Path) -> None:
    proc = subprocess.run(
        ["fusermount3", "-u", str(mount_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip()
        if "busy" in err.lower():
            raise RuntimeError("Folder is busy — close files or terminals inside it before locking.")
        raise RuntimeError(f"Failed to lock folder: {err}")


@dataclass(frozen=True)
class CreatedFolderVault:
    slug: str
    name: str
    mount_path: Path
    vault_path: Path
    recovery_key_formatted: str
    step_count: int
    migrated_items: int
    paranoid_mode: bool


def create_folder_vault(
    *,
    mount_path_raw: str,
    milestones: list[Milestone],
    passphrase: str,
    adapter: str,
    save_path: str = "",
    name: str = "",
    paranoid_mode: bool = False,
    folders_dir: Path = FOLDERS_DIR,
    iterations: int = DEFAULT_ARGON2_ITERATIONS,
    memory_kb: int = DEFAULT_ARGON2_MEMORY_KB,
    lanes: int = DEFAULT_ARGON2_LANES,
) -> CreatedFolderVault:
    """Create a gocryptfs folder vault protected by a game keyhole + passphrase.

    Crash & failure safety invariant:
    - Original plaintext files in `mount_path` are NEVER modified or deleted until
      (1) all encrypted files are copied into `cipher/` and unmounted cleanly,
      (2) `vault.enc` (with both primary and recovery wrappers) is durably written + fsynced, and
      (3) `vault.enc` is read back from disk and verified decryptable with BOTH keys.
    - If any failure occurs BEFORE commit, originals remain untouched and incomplete `folder_root` is cleaned up.
    - Once committed, `folder_root` is NEVER deleted on any error path, guaranteeing a recoverable copy always exists.
    """
    if not is_gocryptfs_available():
        raise RuntimeError("gocryptfs and fusermount3 are required (install with: omarchy pkg add gocryptfs)")
    if not milestones:
        raise ValueError("At least one milestone is required to create a folder keyhole")
    if len(passphrase) < 4:
        raise ValueError("Passphrase must be at least 4 characters")

    mount_path = validate_folder_mount_path(mount_path_raw)
    if is_path_mounted(mount_path):
        raise ValueError(f"Folder is already a mountpoint: {mount_path}")

    folders_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(folders_dir, 0o700)

    for existing in list_folder_vaults(folders_dir):
        if Path(existing["mount_path"]).resolve() == mount_path:
            raise ValueError(f"Folder is already managed by Keyhole ({existing['name']})")

    display_name = name.strip() or mount_path.name
    slug = _make_slug(display_name, folders_dir)
    folder_root = folders_dir / slug
    cipher_dir = folder_root / "cipher"
    vault_path = folder_root / "vault.enc"

    master_pass = secrets.token_urlsafe(32)
    recovery_seed = secrets.token_bytes(32)
    recovery_key_formatted = format_recovery_key(recovery_seed)
    canonical = canonicalize_sequence(milestones)

    migrated = 0
    existing_entries: list[Path] = []
    vault_committed = False

    folder_root.mkdir(parents=True, exist_ok=True)
    os.chmod(folder_root, 0o700)

    try:
        # Phase 1: Initialize cipher dir and copy any existing files WITHOUT touching originals.
        _run_gocryptfs_init(cipher_dir, master_pass)

        if mount_path.exists():
            existing_entries = list(mount_path.iterdir())
            if existing_entries:
                stage_mnt = Path(tempfile.mkdtemp(prefix="keyhole-init-", dir=str(runtime_dir())))
                try:
                    _run_gocryptfs_mount(cipher_dir, stage_mnt, master_pass)
                    try:
                        for item in existing_entries:
                            dst = stage_mnt / item.name
                            if item.is_dir() and not item.is_symlink():
                                shutil.copytree(item, dst, symlinks=True)
                            else:
                                shutil.copy2(item, dst, follow_symlinks=False)
                            migrated += 1
                    finally:
                        _run_fusermount_unmount(stage_mnt)
                finally:
                    shutil.rmtree(stage_mnt, ignore_errors=True)
        else:
            mount_path.mkdir(parents=True, exist_ok=True)
            os.chmod(mount_path, 0o700)

        # Phase 2: Flush all encrypted backing files & directory entries to disk,
        # then durably commit vault.enc (both primary and recovery wrappers).
        # Any fsync failure aborts BEFORE vault_committed=True and BEFORE plaintext deletion.
        _fsync_tree(cipher_dir)
        vault_doc = encrypt_secret_vault(
            kind="folder",
            secret_payload={"gocryptfs_pass": master_pass},
            canonical_sequence=canonical,
            passphrase=passphrase,
            adapter=adapter,
            save_path=save_path,
            step_count=len(milestones),
            paranoid_mode=paranoid_mode,
            extra_public={
                "slug": slug,
                "name": display_name,
                "mount_path": str(mount_path),
            },
            wrap_recovery_seed=recovery_seed,
            iterations=iterations,
            memory_kb=memory_kb,
            lanes=lanes,
        )
        _write_durable_json(vault_path, vault_doc, mode=0o600)
        _fsync_dir(folders_dir)

        # Phase 3: Re-read from disk and verify BOTH primary and recovery decryption succeed.
        disk_doc = json.loads(vault_path.read_text(encoding="utf-8"))
        check_primary = decrypt_secret_vault(disk_doc, canonical_sequence=canonical, passphrase=passphrase)
        check_recovery = decrypt_secret_vault_with_recovery(disk_doc, recovery_key_formatted)
        if check_primary.get("gocryptfs_pass") != master_pass or check_recovery.get("gocryptfs_pass") != master_pass:
            raise RuntimeError("Vault durability self-check failed")

        # Point of no-delete: encrypted backing copy + verified recovery metadata are durably committed.
        vault_committed = True
    except Exception:
        if not vault_committed:
            # Originals were never modified; safe to clean up uncommitted vault directory.
            shutil.rmtree(folder_root, ignore_errors=True)
        raise

    # Phase 4: Only AFTER durable commit & verification, remove plaintext originals from mount_path.
    # On any error here, folder_root is intentionally RETAINED so the user's files remain recoverable.
    if existing_entries:
        cleanup_errors: list[str] = []
        for item in existing_entries:
            try:
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink()
            except OSError as exc:
                cleanup_errors.append(f"{item.name}: {exc}")
        if cleanup_errors:
            raise RuntimeError(
                "Encrypted vault and recovery metadata were safely committed, "
                "but some original plaintext entries could not be removed "
                f"(your encrypted vault was preserved): {'; '.join(cleanup_errors)}"
            )

    return CreatedFolderVault(
        slug=slug,
        name=display_name,
        mount_path=mount_path,
        vault_path=vault_path,
        recovery_key_formatted=recovery_key_formatted,
        step_count=len(milestones),
        migrated_items=migrated,
        paranoid_mode=paranoid_mode,
    )


def load_folder_vault(slug: str, folders_dir: Path = FOLDERS_DIR) -> tuple[dict[str, Any], Path]:
    if not slug or "/" in slug or ".." in slug:
        raise ValueError("Invalid folder vault slug")
    folder_root = folders_dir / slug
    vault_path = folder_root / "vault.enc"
    cipher_dir = folder_root / "cipher"
    if not vault_path.is_file() or not cipher_dir.is_dir():
        raise FileNotFoundError(f"Folder vault '{slug}' not found")
    doc = json.loads(vault_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("kind") != "folder":
        raise ValueError("Corrupted folder vault metadata")
    return doc, cipher_dir


def list_folder_vaults(folders_dir: Path = FOLDERS_DIR) -> list[dict[str, Any]]:
    if not folders_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for entry in sorted(folders_dir.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.is_symlink():
            continue
        vpath = entry / "vault.enc"
        cipher_dir = entry / "cipher"
        if not vpath.is_file() or not cipher_dir.is_dir():
            continue
        try:
            doc = json.loads(vpath.read_text(encoding="utf-8"))
            mp = Path(str(doc.get("mount_path", "")))
            out.append(
                {
                    "slug": entry.name,
                    "name": str(doc.get("name") or entry.name),
                    "mount_path": str(mp),
                    "adapter": str(doc.get("adapter", "")),
                    "save_path": str(doc.get("save_path", "")),
                    "paranoid_mode": bool(doc.get("paranoid_mode", False)),
                    "unlocked": is_vault_mounted(mp, cipher_dir),
                }
            )
        except (OSError, ValueError):
            continue
    return out


def unlock_and_mount_folder(
    slug: str,
    *,
    canonical_sequence: bytes,
    passphrase: str,
    folders_dir: Path = FOLDERS_DIR,
) -> tuple[bool, str, Path | None]:
    doc, cipher_dir = load_folder_vault(slug, folders_dir)
    mount_path = Path(str(doc["mount_path"]))
    try:
        payload = decrypt_secret_vault(
            doc,
            canonical_sequence=canonical_sequence,
            passphrase=passphrase,
        )
    except (InvalidTag, ValueError, KeyError):
        return False, "Invalid passphrase or keyhole sequence", None

    master_pass = str(payload.get("gocryptfs_pass", ""))
    if not master_pass:
        return False, "Corrupted folder master key", None

    if is_vault_mounted(mount_path, cipher_dir):
        return True, f"Folder '{doc.get('name', slug)}' is already unlocked", mount_path
    if is_path_mounted(mount_path):
        return False, f"Refusing to mount: another filesystem is already mounted at {mount_path}", None

    _run_gocryptfs_mount(cipher_dir, mount_path, master_pass)
    return True, f"Unlocked {doc.get('name', slug)} at {mount_path}", mount_path


def recover_and_mount_folder(
    slug: str,
    recovery_key_formatted: str,
    *,
    folders_dir: Path = FOLDERS_DIR,
) -> Path:
    doc, cipher_dir = load_folder_vault(slug, folders_dir)
    mount_path = Path(str(doc["mount_path"]))
    payload = decrypt_secret_vault_with_recovery(doc, recovery_key_formatted)
    master_pass = str(payload.get("gocryptfs_pass", ""))
    if not master_pass:
        raise ValueError("Corrupted folder master key")
    if is_vault_mounted(mount_path, cipher_dir):
        return mount_path
    if is_path_mounted(mount_path):
        raise RuntimeError(f"Refusing to mount: another filesystem is already mounted at {mount_path}")
    _run_gocryptfs_mount(cipher_dir, mount_path, master_pass)
    return mount_path


def lock_folder(slug: str, folders_dir: Path = FOLDERS_DIR) -> tuple[bool, str]:
    doc, cipher_dir = load_folder_vault(slug, folders_dir)
    mount_path = Path(str(doc["mount_path"]))
    if not is_vault_mounted(mount_path, cipher_dir):
        if is_path_mounted(mount_path):
            raise RuntimeError(f"Refusing to unmount {mount_path}: active mount does not belong to vault '{slug}'")
        return True, f"Folder '{doc.get('name', slug)}' is already locked"
    _run_fusermount_unmount(mount_path)
    return True, f"Locked {doc.get('name', slug)}"


def unencrypt_folder(slug: str, folders_dir: Path = FOLDERS_DIR) -> tuple[bool, str]:
    """Permanently restore an UNLOCKED folder to normal plaintext and delete its Keyhole vault.

    Safety:
    - Verifies via /proc/mounts that `mount_path` is specifically a `fuse.gocryptfs` mount
      backed by THIS vault's `cipher/` directory (refuses foreign mounts).
    - Stages a full copy on the same filesystem BEFORE unmounting.
    - If unmount fails (e.g. folder busy), cleans up staging and leaves the vault intact.
    - Deletes ~/.local/share/keyhole/folders/<slug> ONLY after plaintext files are restored.
    """
    doc, cipher_dir = load_folder_vault(slug, folders_dir)
    mount_path = Path(str(doc["mount_path"]))
    display_name = str(doc.get("name") or slug)

    if not is_vault_mounted(mount_path, cipher_dir):
        if is_path_mounted(mount_path):
            raise RuntimeError(
                f"Refusing to unencrypt '{display_name}': the active mount exposed at {mount_path} is not backed by this vault's encrypted store."
            )
        raise RuntimeError(f"Unlock '{display_name}' first before permanently unencrypting it.")

    initial_dev = os.stat(mount_path).st_dev
    staging = Path(
        tempfile.mkdtemp(prefix=f".keyhole-unencrypt-{slug}-", dir=str(mount_path.parent))
    )
    os.chmod(staging, 0o700)
    restored = 0

    try:
        for item in mount_path.iterdir():
            dst = staging / item.name
            if item.is_dir() and not item.is_symlink():
                shutil.copytree(item, dst, symlinks=True)
            else:
                shutil.copy2(item, dst, follow_symlinks=False)
            restored += 1

        # Re-verify topmost active mount identity and device ID right before unmounting.
        if not is_vault_mounted(mount_path, cipher_dir) or os.stat(mount_path).st_dev != initial_dev:
            raise RuntimeError(f"Mount identity changed for '{display_name}' before unmount; aborting safely.")
        _fsync_tree(staging)
        _run_fusermount_unmount(mount_path)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    for item in staging.iterdir():
        shutil.move(str(item), str(mount_path / item.name))
    _fsync_dir(mount_path)
    shutil.rmtree(staging, ignore_errors=True)

    shutil.rmtree(folders_dir / slug)
    return True, f"Unencrypted '{display_name}' ({restored} item{'s' if restored != 1 else ''} restored to plaintext)"


def lock_all_folders(folders_dir: Path = FOLDERS_DIR) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for item in list_folder_vaults(folders_dir):
        if not item["unlocked"]:
            continue
        try:
            ok, msg = lock_folder(item["slug"], folders_dir)
            results.append({"slug": item["slug"], "ok": ok, "message": msg})
        except Exception as exc:  # noqa: BLE001
            results.append({"slug": item["slug"], "ok": False, "message": str(exc)})
    return results
