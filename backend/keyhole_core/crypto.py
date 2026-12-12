"""Cryptographic primitives for Keyhole.

Key derivation: Argon2id(canonical_game_sequence || 0x00 || passphrase)
Vault cipher:   ChaCha20-Poly1305 AEAD
Auth keypair:   Ed25519 (primary encrypted key + offline Base32 recovery key)
Folder vaults:  256-bit random master key wrapped by both (sequence + passphrase)
                and an independent offline Base32 recovery key
Trigger check:  Salted HMAC-SHA256 (omitted in Paranoid mode)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

VAULT_VERSION = 1
DEFAULT_ARGON2_ITERATIONS = 3
DEFAULT_ARGON2_MEMORY_KB = 65536
DEFAULT_ARGON2_LANES = 4
KEY_LEN = 32
NONCE_LEN = 12


@dataclass(frozen=True)
class KeyPairBundle:
    private_bytes: bytes
    public_bytes: bytes

    def public_b64(self) -> str:
        return base64.b64encode(self.public_bytes).decode("ascii")


def generate_ed25519_keypair() -> KeyPairBundle:
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return KeyPairBundle(private_bytes=priv_raw, public_bytes=pub_raw)


def format_recovery_key(seed_bytes: bytes) -> str:
    """Encode a 32-byte secret seed as grouped Base32 with a 2-byte SHA-256 checksum."""
    if len(seed_bytes) != 32:
        raise ValueError("Recovery seed must be 32 bytes")
    checksum = hashlib.sha256(b"keyhole-recovery-v1:" + seed_bytes).digest()[:2]
    encoded = base64.b32encode(seed_bytes + checksum).decode("ascii").rstrip("=")
    groups = [encoded[i : i + 4] for i in range(0, len(encoded), 4)]
    return "-".join(groups)


def parse_recovery_seed(formatted: str) -> bytes:
    """Decode and checksum-verify a grouped Base32 recovery key back to its 32-byte seed."""
    cleaned = "".join(ch for ch in formatted.strip().upper() if ch.isalnum())
    if not cleaned:
        raise ValueError("Empty recovery key")
    pad_len = (-len(cleaned)) % 8
    raw = base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    if len(raw) != 34:
        raise ValueError("Invalid recovery key length")
    seed, checksum = raw[:32], raw[32:]
    expected = hashlib.sha256(b"keyhole-recovery-v1:" + seed).digest()[:2]
    if not hmac.compare_digest(checksum, expected):
        raise ValueError("Recovery key checksum mismatch (check for typos)")
    return seed


def parse_recovery_key(formatted: str) -> KeyPairBundle:
    """Decode an offline Base32 recovery key into an Ed25519 keypair."""
    seed = parse_recovery_seed(formatted)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return KeyPairBundle(private_bytes=seed, public_bytes=pub_raw)


def derive_vault_key(
    canonical_sequence: bytes,
    passphrase: str,
    salt: bytes,
    *,
    iterations: int = DEFAULT_ARGON2_ITERATIONS,
    memory_kb: int = DEFAULT_ARGON2_MEMORY_KB,
    lanes: int = DEFAULT_ARGON2_LANES,
) -> bytes:
    """Derive a 32-byte AEAD key binding both the game sequence and user passphrase."""
    if not canonical_sequence:
        raise ValueError("Canonical sequence cannot be empty")
    if not passphrase:
        raise ValueError("Passphrase cannot be empty")
    seq_digest = hashlib.sha256(canonical_sequence).digest()
    pass_bytes = passphrase.encode("utf-8")
    material = (
        b"keyhole-v1:"
        + len(canonical_sequence).to_bytes(4, "big")
        + seq_digest
        + canonical_sequence
        + b"\x00"
        + len(pass_bytes).to_bytes(4, "big")
        + pass_bytes
    )
    kdf = Argon2id(
        salt=salt,
        length=KEY_LEN,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_kb,
    )
    return kdf.derive(material)


def derive_recovery_wrap_key(recovery_seed: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte AEAD key from a high-entropy 256-bit recovery seed."""
    return hmac.new(salt, b"keyhole-folder-recovery-v1:" + recovery_seed, hashlib.sha256).digest()


def compute_trigger_digest(canonical_sequence: bytes, trigger_salt: bytes) -> str:
    """Salted HMAC-SHA256 digest used solely to detect when the keyhole is reached."""
    mac = hmac.new(trigger_salt, b"keyhole-trigger-v1:" + canonical_sequence, hashlib.sha256)
    return mac.hexdigest()


def verify_trigger_digest(canonical_sequence: bytes, trigger_salt: bytes, expected_hex: str) -> bool:
    actual = compute_trigger_digest(canonical_sequence, trigger_salt)
    return hmac.compare_digest(actual, expected_hex)


def _vault_aad(version: int, kind: str, adapter: str, salt_b64: str) -> bytes:
    return f"keyhole:v{version}:{kind}:{adapter}:{salt_b64}".encode("utf-8")


def encrypt_secret_vault(
    *,
    kind: str,
    secret_payload: dict[str, Any],
    canonical_sequence: bytes,
    passphrase: str,
    adapter: str,
    save_path: str,
    step_count: int,
    paranoid_mode: bool = False,
    extra_public: dict[str, Any] | None = None,
    wrap_recovery_seed: bytes | None = None,
    iterations: int = DEFAULT_ARGON2_ITERATIONS,
    memory_kb: int = DEFAULT_ARGON2_MEMORY_KB,
    lanes: int = DEFAULT_ARGON2_LANES,
) -> dict[str, Any]:
    """Encrypt an arbitrary secret JSON payload under (canonical_sequence || passphrase)."""
    kdf_salt = secrets.token_bytes(16)
    salt_b64 = base64.b64encode(kdf_salt).decode("ascii")
    aead_key = derive_vault_key(
        canonical_sequence,
        passphrase,
        kdf_salt,
        iterations=iterations,
        memory_kb=memory_kb,
        lanes=lanes,
    )
    nonce = secrets.token_bytes(NONCE_LEN)
    aad = _vault_aad(VAULT_VERSION, kind, adapter, salt_b64)
    plaintext = json.dumps(secret_payload, sort_keys=True).encode("utf-8")
    ciphertext = ChaCha20Poly1305(aead_key).encrypt(nonce, plaintext, aad)

    trigger_obj: dict[str, Any] | None = None
    if not paranoid_mode:
        trigger_salt = secrets.token_bytes(16)
        trigger_obj = {
            "salt": base64.b64encode(trigger_salt).decode("ascii"),
            "step_count": int(step_count),
            "digest": compute_trigger_digest(canonical_sequence, trigger_salt),
        }

    recovery_wrap: dict[str, str] | None = None
    if wrap_recovery_seed is not None:
        rec_salt = secrets.token_bytes(16)
        rec_salt_b64 = base64.b64encode(rec_salt).decode("ascii")
        rec_key = derive_recovery_wrap_key(wrap_recovery_seed, rec_salt)
        rec_nonce = secrets.token_bytes(NONCE_LEN)
        rec_aad = _vault_aad(VAULT_VERSION, f"{kind}-recovery", adapter, rec_salt_b64)
        rec_ct = ChaCha20Poly1305(rec_key).encrypt(rec_nonce, plaintext, rec_aad)
        recovery_wrap = {
            "salt": rec_salt_b64,
            "nonce": base64.b64encode(rec_nonce).decode("ascii"),
            "ciphertext": base64.b64encode(rec_ct).decode("ascii"),
        }

    doc: dict[str, Any] = {
        "version": VAULT_VERSION,
        "kind": kind,
        "adapter": adapter,
        "save_path": save_path,
        "paranoid_mode": bool(paranoid_mode),
        "kdf": {
            "name": "argon2id",
            "salt": salt_b64,
            "iterations": iterations,
            "memory_kb": memory_kb,
            "lanes": lanes,
        },
        "cipher": "chacha20poly1305",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "trigger": trigger_obj,
    }
    if recovery_wrap is not None:
        doc["recovery_wrap"] = recovery_wrap
    if extra_public:
        doc.update(extra_public)
    return doc


def decrypt_secret_vault(
    vault: dict[str, Any],
    *,
    canonical_sequence: bytes,
    passphrase: str,
) -> dict[str, Any]:
    """Decrypt a vault payload using (canonical_sequence || passphrase)."""
    version = int(vault["version"])
    kind = str(vault.get("kind", "root"))
    adapter = str(vault["adapter"])
    kdf_cfg = vault["kdf"]
    salt_b64 = str(kdf_cfg["salt"])
    salt = base64.b64decode(salt_b64)
    aead_key = derive_vault_key(
        canonical_sequence,
        passphrase,
        salt,
        iterations=int(kdf_cfg["iterations"]),
        memory_kb=int(kdf_cfg["memory_kb"]),
        lanes=int(kdf_cfg["lanes"]),
    )
    nonce = base64.b64decode(vault["nonce"])
    ciphertext = base64.b64decode(vault["ciphertext"])
    aad = _vault_aad(version, kind, adapter, salt_b64)
    plaintext = ChaCha20Poly1305(aead_key).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def decrypt_secret_vault_with_recovery(vault: dict[str, Any], recovery_key_formatted: str) -> dict[str, Any]:
    """Decrypt a folder vault payload using its offline Base32 recovery key."""
    wrap = vault.get("recovery_wrap")
    if not isinstance(wrap, dict):
        raise ValueError("Vault does not contain a recovery wrapper")
    seed = parse_recovery_seed(recovery_key_formatted)
    version = int(vault["version"])
    kind = str(vault.get("kind", "folder"))
    adapter = str(vault["adapter"])
    rec_salt_b64 = str(wrap["salt"])
    rec_salt = base64.b64decode(rec_salt_b64)
    rec_key = derive_recovery_wrap_key(seed, rec_salt)
    rec_nonce = base64.b64decode(wrap["nonce"])
    rec_ct = base64.b64decode(wrap["ciphertext"])
    rec_aad = _vault_aad(version, f"{kind}-recovery", adapter, rec_salt_b64)
    plaintext = ChaCha20Poly1305(rec_key).decrypt(rec_nonce, rec_ct, rec_aad)
    return json.loads(plaintext.decode("utf-8"))


def encrypt_vault_payload(
    *,
    canonical_sequence: bytes,
    passphrase: str,
    private_key_bytes: bytes,
    public_key_bytes: bytes,
    recovery_public_bytes: bytes,
    adapter: str,
    save_path: str,
    step_count: int,
    paranoid_mode: bool = False,
    iterations: int = DEFAULT_ARGON2_ITERATIONS,
    memory_kb: int = DEFAULT_ARGON2_MEMORY_KB,
    lanes: int = DEFAULT_ARGON2_LANES,
) -> dict[str, Any]:
    """Create the on-disk encrypted root Ed25519 vault dictionary."""
    return encrypt_secret_vault(
        kind="root",
        secret_payload={
            "ed25519_private_b64": base64.b64encode(private_key_bytes).decode("ascii"),
            "adapter": adapter,
        },
        canonical_sequence=canonical_sequence,
        passphrase=passphrase,
        adapter=adapter,
        save_path=save_path,
        step_count=step_count,
        paranoid_mode=paranoid_mode,
        extra_public={
            "primary_public_b64": base64.b64encode(public_key_bytes).decode("ascii"),
            "recovery_public_b64": base64.b64encode(recovery_public_bytes).decode("ascii"),
        },
        iterations=iterations,
        memory_kb=memory_kb,
        lanes=lanes,
    )


def decrypt_vault_private_key(
    vault: dict[str, Any],
    *,
    canonical_sequence: bytes,
    passphrase: str,
) -> bytes:
    """Decrypt the Ed25519 private key bytes using the game sequence + passphrase."""
    payload = decrypt_secret_vault(
        vault,
        canonical_sequence=canonical_sequence,
        passphrase=passphrase,
    )
    priv_bytes = base64.b64decode(payload["ed25519_private_b64"])
    if len(priv_bytes) != 32:
        raise InvalidTag("Corrupted private key length")
    return priv_bytes


ELEVATE_V2_PREFIX = b"keyhole-elevate-v2:"


def build_elevate_transcript(
    *,
    session_id: bytes,
    peer_uid: int,
    peer_pid: int,
    signer_uid: int,
    nonce: bytes,
) -> bytes:
    """Construct the domain-separated, invocation-bound elevation handshake transcript."""
    if len(session_id) != 32:
        raise ValueError("session_id must be 32 bytes")
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")
    return (
        ELEVATE_V2_PREFIX
        + session_id
        + struct.pack("!III", peer_uid, peer_pid, signer_uid)
        + nonce
    )


def sign_elevate_transcript(private_key_bytes: bytes, transcript: bytes) -> bytes:
    """Sign an invocation-bound elevation transcript with an Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(transcript)


def sign_challenge(private_key_bytes: bytes, challenge_nonce: bytes) -> bytes:
    """Sign a one-time server challenge nonce with an Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(b"keyhole-elevate-v1:" + challenge_nonce)


def verify_challenge_signature(
    authorized_public_keys_b64: list[str],
    challenge_nonce: bytes,
    signature: bytes,
) -> bool:
    """Return True if signature is valid for any authorized Ed25519 public key."""
    message = b"keyhole-elevate-v1:" + challenge_nonce
    for pub_b64 in authorized_public_keys_b64:
        pub_b64 = pub_b64.strip()
        if not pub_b64 or pub_b64.startswith("#"):
            continue
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            pub.verify(signature, message)
            return True
        except (ValueError, InvalidSignature):
            continue
    return False
