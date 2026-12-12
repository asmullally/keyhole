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


def is_gocryptfs_available() -> bool:
    return shutil.which("gocryptfs") is not None and shutil.which("fusermount3") is not None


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
    # Prevent locking a parent of Keyhole's own data directory
    keyhole_data = FOLDERS_DIR.resolve()
    if resolved == keyhole_data or resolved in keyhole_data.parents:
        raise ValueError("Refusing to lock Keyhole's own data directory")
    return resolved


def is_path_mounted(mount_path: Path) -> bool:
    target = str(mount_path.resolve())
    try:
        for line in Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                # /proc/mounts escapes spaces as \040
                mp = parts[1].replace("\\040", " ")
                if mp == target:
                    return True
    except OSError:
        return os.path.ismount(target)
    return False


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
    """Create a new gocryptfs folder vault protected by a game keyhole + passphrase."""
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

    # Reject duplicate mount_path across existing folder vaults
    for existing in list_folder_vaults(folders_dir):
        if Path(existing["mount_path"]).resolve() == mount_path:
            raise ValueError(f"Folder is already managed by Keyhole ({existing['name']})")

    display_name = name.strip() or mount_path.name
    slug = _make_slug(display_name, folders_dir)
    folder_root = folders_dir / slug
    cipher_dir = folder_root / "cipher"
    vault_path = folder_root / "vault.enc"

    master_pass = secrets.token_urlsafe(32)  # 256-bit random gocryptfs key
    recovery_seed = secrets.token_bytes(32)
    canonical = canonicalize_sequence(milestones)

    migrated = 0
    folder_root.mkdir(parents=True, exist_ok=True)
    os.chmod(folder_root, 0o700)

    try:
        _run_gocryptfs_init(cipher_dir, master_pass)

        # If the target directory already exists with files, migrate them safely into cipher/.
        if mount_path.exists():
            entries = list(mount_path.iterdir())
            if entries:
                stage_mnt = Path(tempfile.mkdtemp(prefix="keyhole-init-", dir=str(runtime_dir())))
                try:
                    _run_gocryptfs_mount(cipher_dir, stage_mnt, master_pass)
                    try:
                        for item in entries:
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

                # Encrypted copy succeeded and unmounted cleanly; now clear plaintext entries.
                for item in entries:
                    if item.is_dir() and not item.is_symlink():
                        shutil.rmtree(item)
                    else:
                        item.unlink()
        else:
            mount_path.mkdir(parents=True, exist_ok=True)
            os.chmod(mount_path, 0o700)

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
        tmp = vault_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(vault_doc, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(vault_path)
    except Exception:
        shutil.rmtree(folder_root, ignore_errors=True)
        raise

    return CreatedFolderVault(
        slug=slug,
        name=display_name,
        mount_path=mount_path,
        vault_path=vault_path,
        recovery_key_formatted=format_recovery_key(recovery_seed),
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
        if not vpath.is_file():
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
                    "unlocked": is_path_mounted(mp),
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

    if is_path_mounted(mount_path):
        return True, f"Folder '{doc.get('name', slug)}' is already unlocked", mount_path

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
    if not is_path_mounted(mount_path):
        _run_gocryptfs_mount(cipher_dir, mount_path, master_pass)
    return mount_path


def lock_folder(slug: str, folders_dir: Path = FOLDERS_DIR) -> tuple[bool, str]:
    doc, _cipher_dir = load_folder_vault(slug, folders_dir)
    mount_path = Path(str(doc["mount_path"]))
    if not is_path_mounted(mount_path):
        return True, f"Folder '{doc.get('name', slug)}' is already locked"
    _run_fusermount_unmount(mount_path)
    return True, f"Locked {doc.get('name', slug)}"


def unencrypt_folder(slug: str, folders_dir: Path = FOLDERS_DIR) -> tuple[bool, str]:
    """Permanently restore an UNLOCKED folder to normal plaintext and delete its Keyhole vault.

    Safety:
    - Requires the folder to be mounted (unlocked) first.
    - Stages a full copy on the same filesystem BEFORE unmounting.
    - If unmount fails (e.g. folder busy), cleans up staging and leaves the vault untouched.
    - Deletes ~/.local/share/keyhole/folders/<slug> ONLY after plaintext files are restored.
    """
    doc, _cipher_dir = load_folder_vault(slug, folders_dir)
    mount_path = Path(str(doc["mount_path"]))
    display_name = str(doc.get("name") or slug)

    if not is_path_mounted(mount_path):
        raise RuntimeError(f"Unlock '{display_name}' first before permanently unencrypting it.")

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

        # Unmount FUSE; if busy, except block cleans up staging while leaving vault intact.
        _run_fusermount_unmount(mount_path)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    # Move staged plaintext items back into the now-unmounted original folder.
    for item in staging.iterdir():
        shutil.move(str(item), str(mount_path / item.name))
    shutil.rmtree(staging, ignore_errors=True)

    # Finally remove the encrypted backing store and vault metadata.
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
