"""Root Ed25519 vault lifecycle: creation, trigger matching, decryption, and key export."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from .config import VAULT_PATH
from .crypto import (
    DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_LANES,
    DEFAULT_ARGON2_MEMORY_KB,
    decrypt_vault_private_key,
    encrypt_vault_payload,
    format_recovery_key,
    generate_ed25519_keypair,
    verify_trigger_digest,
)
from .protocol import Milestone, canonicalize_sequence


@dataclass(frozen=True)
class CreatedVaultResult:
    vault_path: Path
    primary_public_b64: str
    recovery_public_b64: str
    recovery_key_formatted: str
    step_count: int
    paranoid_mode: bool


def vault_exists(path: Path = VAULT_PATH) -> bool:
    return path.is_file()


def load_vault(path: Path = VAULT_PATH) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"No Keyhole vault found at {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("Unsupported or corrupted vault file")
    return data


def save_vault(vault: dict[str, Any], path: Path = VAULT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    encoded = (json.dumps(vault, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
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
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    dfd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def create_vault(
    *,
    milestones: list[Milestone],
    passphrase: str,
    adapter: str,
    save_path: str = "",
    paranoid_mode: bool = False,
    vault_path: Path = VAULT_PATH,
    iterations: int = DEFAULT_ARGON2_ITERATIONS,
    memory_kb: int = DEFAULT_ARGON2_MEMORY_KB,
    lanes: int = DEFAULT_ARGON2_LANES,
) -> CreatedVaultResult:
    if not milestones:
        raise ValueError("At least one milestone is required to create a keyhole")
    if len(passphrase) < 4:
        raise ValueError("Passphrase must be at least 4 characters")

    canonical = canonicalize_sequence(milestones)
    primary = generate_ed25519_keypair()
    recovery = generate_ed25519_keypair()

    vault = encrypt_vault_payload(
        canonical_sequence=canonical,
        passphrase=passphrase,
        private_key_bytes=primary.private_bytes,
        public_key_bytes=primary.public_bytes,
        recovery_public_bytes=recovery.public_bytes,
        adapter=adapter,
        save_path=save_path,
        step_count=len(milestones),
        paranoid_mode=paranoid_mode,
        iterations=iterations,
        memory_kb=memory_kb,
        lanes=lanes,
    )
    save_vault(vault, vault_path)

    return CreatedVaultResult(
        vault_path=vault_path,
        primary_public_b64=primary.public_b64(),
        recovery_public_b64=recovery.public_b64(),
        recovery_key_formatted=format_recovery_key(recovery.private_bytes),
        step_count=len(milestones),
        paranoid_mode=paranoid_mode,
    )


def match_live_trigger(vault: dict[str, Any], live_milestones: list[Milestone]) -> bytes | None:
    """Check if the trailing window of live_milestones matches the vault's auto-trigger HMAC."""
    trigger = vault.get("trigger")
    if not isinstance(trigger, dict):
        return None
    step_count = int(trigger.get("step_count", 0))
    if step_count <= 0 or len(live_milestones) < step_count:
        return None

    salt = base64.b64decode(trigger["salt"])
    expected_hex = str(trigger["digest"])

    window = live_milestones[-step_count:]
    candidate = canonicalize_sequence(window)
    if verify_trigger_digest(candidate, salt, expected_hex):
        return candidate
    return None


def unlock_vault_key(
    vault: dict[str, Any],
    *,
    canonical_sequence: bytes,
    passphrase: str,
) -> bytes | None:
    try:
        return decrypt_vault_private_key(
            vault,
            canonical_sequence=canonical_sequence,
            passphrase=passphrase,
        )
    except (InvalidTag, ValueError, KeyError):
        return None


def authorized_pub_contents(primary_public_b64: str, recovery_public_b64: str) -> str:
    return (
        "# Keyhole authorized Ed25519 public keys (root-owned)\n"
        f"{primary_public_b64.strip()} primary\n"
        f"{recovery_public_b64.strip()} recovery\n"
    )


def vault_summary(path: Path = VAULT_PATH) -> dict[str, Any]:
    if not path.is_file():
        return {"configured": False}
    try:
        v = load_vault(path)
        return {
            "configured": True,
            "adapter": v.get("adapter", ""),
            "save_path": v.get("save_path", ""),
            "paranoid_mode": bool(v.get("paranoid_mode", False)),
            "has_trigger": v.get("trigger") is not None,
            "primary_public_b64": v.get("primary_public_b64", ""),
            "recovery_public_b64": v.get("recovery_public_b64", ""),
        }
    except (OSError, ValueError):
        return {"configured": False, "corrupted": True}
