#!/bin/bash
# Keyhole — Privileged setup helper
# Installs and upgrades root-owned /usr/local/bin/keyhole-elevate, /usr/local/bin/keyhole,
# versioned immutable releases under /usr/local/lib/keyhole/releases/ with an atomic
# /usr/local/lib/keyhole/current pointer, /etc/keyhole/authorized.pub, and manages
# Standard vs. Strict sudo mode safely via visudo-validated drop-ins.

set -euo pipefail
umask 022

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ELEVATE_SRC="$REPO_DIR/backend/keyhole-elevate"
CORE_SRC="$REPO_DIR/backend/keyhole_core"
ELEVATE_DST="/usr/local/bin/keyhole-elevate"
CLI_DST="/usr/local/bin/keyhole"
LIB_DST="/usr/local/lib/keyhole"
ETC_DIR="/etc/keyhole"
AUTH_PUB_DST="$ETC_DIR/authorized.pub"
SUDOERS_BASE="/etc/sudoers.d/50-keyhole"
SUDOERS_STRICT="/etc/sudoers.d/99-keyhole-strict"

usage() {
  cat <<'USAGE'
Usage: setup-privilege.sh <command> [options]

Commands:
  install --user <username> [--pub <authorized.pub>] [--vault <vault.enc>]
      Install/upgrade root-owned keyhole-elevate, root-owned recovery CLI (/usr/local/bin/keyhole +
      versioned /usr/local/lib/keyhole/releases/), authorized public keys, and base sudoers rule
      atomically with live compatibility + vault-key verification and verified rollback on failure.
  update-keys [--user <username>] [--pub <authorized.pub>] [--vault <vault.enc>] [--pending-vault <vault.enc.pending>]
      Atomically switch verifier + recovery CLI/library via /usr/local/lib/keyhole/current and
      perform a transitional union key rotation + pending vault promotion, verifying the installed
      keys match the user's current recovery vault before retaining or restoring Strict Mode.
  strict --user <username> [--vault <vault.enc>] --enable | --disable
      Toggle Strict Mode (disables normal password sudo for <username>, keeping
      only keyhole-elevate + verified root-owned offline recovery CLI matching <username>'s vault).
  verify-recovery [--user <username>] [--vault <vault.enc>]
      Verify all root-owned recovery binaries, active release tree, keys matching the recovery vault,
      sudoers rules, and live verifier/client handshake compatibility.
  uninstall
      Remove keyhole-elevate, /usr/local/bin/keyhole, /usr/local/lib/keyhole, sudoers drop-ins, and /etc/keyhole.
USAGE
}

require_root() {
  if [[ $(id -u) -ne 0 ]]; then
    echo "setup-privilege.sh must be run as root (use sudo or pkexec)." >&2
    exit 1
  fi
}

validate_username() {
  local user="$1"
  if [[ ! $user =~ ^[a-z_][a-z0-9_-]*$ ]]; then
    echo "Invalid username: $user" >&2
    exit 1
  fi
  id "$user" >/dev/null 2>&1 || {
    echo "User does not exist: $user" >&2
    exit 1
  }
}

_expected_owner_uid() {
  local expected_uid=0
  if [[ $(id -u) -ne 0 && -n ${KEYHOLE_EXPECTED_OWNER_UID:-} ]]; then
    expected_uid="$KEYHOLE_EXPECTED_OWNER_UID"
  fi
  printf '%s' "$expected_uid"
}

_install_file() {
  local mode="$1"
  local src="$2"
  local dst="$3"
  if [[ $(id -u) -eq 0 ]]; then
    install -o root -g root -m "$mode" "$src" "$dst"
  else
    install -m "$mode" "$src" "$dst"
  fi
}

_install_dir() {
  local mode="$1"
  local dst="$2"
  if [[ $(id -u) -eq 0 ]]; then
    install -d -o root -g root -m "$mode" "$dst"
  else
    install -d -m "$mode" "$dst"
  fi
}

_chown_tree_root() {
  local target="$1"
  if [[ $(id -u) -eq 0 ]]; then
    chown -R root:root "$target"
  fi
}

_chown_symlink_root() {
  local link_path="$1"
  if [[ $(id -u) -eq 0 ]]; then
    chown -h root:root "$link_path"
  fi
}

# Atomically install a regular file with full file + parent-directory fsync durability barrier.
install_file_durable() {
  local mode="$1"
  local src="$2"
  local dst="$3"
  [[ -f $src && ! -L $src ]] || { echo "Durable install failed: missing regular source $src" >&2; return 1; }
  local dst_dir
  dst_dir="$(dirname "$dst")"
  [[ -d $dst_dir && ! -L $dst_dir ]] || { echo "Durable install failed: missing directory $dst_dir" >&2; return 1; }
  if [[ -L $dst ]]; then
    echo "Durable install failed: refusing symlink destination $dst" >&2
    return 1
  fi
  /usr/bin/python3 -I -B - "$mode" "$src" "$dst" <<'PY' || return 1
import os, stat, sys
from pathlib import Path

mode = int(sys.argv[1], 8)
src = Path(sys.argv[2])
dst = Path(sys.argv[3])

src_fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st = os.fstat(src_fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Source is not a regular file: {src}")
    data = os.read(src_fd, st.st_size + 1)
finally:
    os.close(src_fd)

tmp = dst.with_name(f".{dst.name}.new.{os.getpid()}")
tmp_fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
try:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(tmp_fd, view[written:])
        if n <= 0:
            raise OSError(f"Short write installing {dst}")
        written += n
    os.fchmod(tmp_fd, mode)
    if os.geteuid() == 0:
        os.fchown(tmp_fd, 0, 0)
    os.fsync(tmp_fd)
finally:
    os.close(tmp_fd)

os.replace(str(tmp), str(dst))
dfd = os.open(str(dst.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
try:
    os.fsync(dfd)
finally:
    os.close(dfd)
PY
  return 0
}

# Flush a directory's entries to stable storage; propagates any OSError.
fsync_dir_strict() {
  local dir_path="$1"
  [[ -d $dir_path && ! -L $dir_path ]] || { echo "Durable sync failed: missing directory $dir_path" >&2; return 1; }
  /usr/bin/python3 -I -B - "$dir_path" <<'PY' || return 1
import os, sys
dfd = os.open(sys.argv[1], os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
try:
    os.fsync(dfd)
finally:
    os.close(dfd)
PY
  return 0
}

# Recursively flush all regular files and directory entries under a tree (bottom-up),
# plus its parent directory, propagating every traversal, stat, open, or fsync error.
fsync_tree_strict() {
  local root_dir="$1"
  [[ -d $root_dir && ! -L $root_dir ]] || { echo "Durable sync failed: missing directory $root_dir" >&2; return 1; }
  /usr/bin/python3 -I -B - "$root_dir" <<'PY' || return 1
import os, stat, sys
from pathlib import Path

root = Path(sys.argv[1])
if root.is_symlink() or not root.is_dir():
    raise OSError(f"Not a non-symlink directory: {root}")

def _raise(exc: OSError) -> None:
    raise exc

def _fsync_dir(p: Path) -> None:
    fd = os.open(str(p), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def _fsync_file(p: Path) -> None:
    fd = os.open(str(p), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

for dirpath, _dirnames, filenames in os.walk(str(root), topdown=False, followlinks=False, onerror=_raise):
    cur = Path(dirpath)
    for fname in filenames:
        fpath = cur / fname
        st = os.lstat(fpath)
        if stat.S_ISLNK(st.st_mode):
            raise OSError(f"Unexpected symlink in durable tree: {fpath}")
        if stat.S_ISREG(st.st_mode):
            _fsync_file(fpath)
    _fsync_dir(cur)

_fsync_dir(root.parent)
PY
  return 0
}

install_sudoers_file() {
  local content="$1"
  local target="$2"
  local tmp
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' RETURN
  printf '%s\n' "$content" > "$tmp"
  chmod 0440 "$tmp"
  visudo -cf "$tmp" >/dev/null || return 1
  _install_dir 0755 "$(dirname "$target")" || return 1
  install_file_durable 0440 "$tmp" "$target" || return 1
}

# Write the immutable root-owned dispatcher for /usr/local/bin/keyhole-elevate.
# Dispatches via os.execv (preserving PID, euid, SUDO_UID, and kernel start time)
# into the active release pointed to by $LIB_DST/current.
_write_elevate_dispatcher() {
  local out_path="$1"
  cat > "$out_path" <<EOF
#!/usr/bin/python3 -IB
"""Immutable Keyhole verifier dispatcher -> active release in $LIB_DST/current."""

import os
import stat
import sys
from pathlib import Path

LIB_ROOT = Path("$LIB_DST")
RELEASES_DIR = (LIB_ROOT / "releases").resolve()
CURRENT_LINK = LIB_ROOT / "current"


def _fail(msg: str) -> None:
    sys.stderr.write(f"[keyhole-elevate] {msg}\n")
    sys.exit(1)


def _check_safe(path: Path, *, is_dir: bool, require_root: bool) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        _fail(f"Unexpected symlink: {path}")
    if is_dir and not stat.S_ISDIR(st.st_mode):
        _fail(f"Expected directory: {path}")
    if not is_dir and not stat.S_ISREG(st.st_mode):
        _fail(f"Expected regular file: {path}")
    if require_root and st.st_uid != 0:
        _fail(f"Unsafe owner on {path}")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        _fail(f"Unsafe write permissions on {path}")


def main() -> None:
    require_root = os.geteuid() == 0
    try:
        link_st = os.lstat(CURRENT_LINK)
    except OSError as exc:
        _fail(f"Missing active release pointer {CURRENT_LINK}: {exc}")
    if not stat.S_ISLNK(link_st.st_mode):
        _fail(f"{CURRENT_LINK} must be a symlink")
    if require_root and link_st.st_uid != 0:
        _fail(f"Unsafe owner on {CURRENT_LINK}")

    try:
        active_rel = CURRENT_LINK.resolve(strict=True)
    except OSError as exc:
        _fail(f"Broken active release pointer: {exc}")
    if active_rel.parent != RELEASES_DIR:
        _fail(f"Active release escapes {RELEASES_DIR}")

    target = active_rel / "keyhole-elevate"
    _check_safe(RELEASES_DIR, is_dir=True, require_root=require_root)
    _check_safe(active_rel, is_dir=True, require_root=require_root)
    _check_safe(target, is_dir=False, require_root=require_root)
    os.execv("/usr/bin/python3", ["/usr/bin/python3", "-IB", str(target), *sys.argv[1:]])


if __name__ == "__main__":
    main()
EOF
  chmod 0755 "$out_path"
  _chown_tree_root "$out_path"
}

# Write the immutable root-owned dispatcher for /usr/local/bin/keyhole.
# Loads keyhole_core strictly from the active release pointed to by $LIB_DST/current.
_write_cli_dispatcher() {
  local out_path="$1"
  cat > "$out_path" <<EOF
#!/usr/bin/python3 -IB
"""Immutable Keyhole recovery CLI dispatcher -> active release in $LIB_DST/current."""

import os
import stat
import sys
from pathlib import Path

LIB_ROOT = Path("$LIB_DST")
RELEASES_DIR = (LIB_ROOT / "releases").resolve()
CURRENT_LINK = LIB_ROOT / "current"


def _resolve_active_release() -> Path:
    st = os.lstat(CURRENT_LINK)
    if not stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"{CURRENT_LINK} must be a symlink")
    active = CURRENT_LINK.resolve(strict=True)
    if active.parent != RELEASES_DIR:
        raise RuntimeError(f"Active release escapes {RELEASES_DIR}")
    ast = os.lstat(active)
    if not stat.S_ISDIR(ast.st_mode) or (ast.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise RuntimeError(f"Unsafe active release directory: {active}")
    return active


active_release = _resolve_active_release()
sys.path.insert(0, str(active_release))

from keyhole_core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF
  chmod 0755 "$out_path"
  _chown_tree_root "$out_path"
}

# Every check below explicitly propagates failure via `|| return 1` so it ALWAYS
# fails closed even when invoked inside `if ! ...` or `... || ...` (where Bash disables set -e).
assert_root_owned_safe() {
  local path="$1"
  local kind="$2" # f or d
  local expected_uid
  expected_uid="$(_expected_owner_uid)"
  if [[ $kind == "f" ]]; then
    [[ -f $path && ! -L $path ]] || { echo "Recovery check failed: missing regular file $path" >&2; return 1; }
  else
    [[ -d $path && ! -L $path ]] || { echo "Recovery check failed: missing directory $path" >&2; return 1; }
  fi
  local uid mode
  uid=$(stat -c '%u' "$path") || { echo "Recovery check failed: cannot stat uid of $path" >&2; return 1; }
  mode=$(stat -c '%a' "$path") || { echo "Recovery check failed: cannot stat mode of $path" >&2; return 1; }
  [[ $uid =~ ^[0-9]+$ && $uid -eq $expected_uid ]] || { echo "Recovery check failed: $path is not owned by uid $expected_uid (got uid=$uid)" >&2; return 1; }
  [[ $mode =~ ^[0-7]+$ ]] || { echo "Recovery check failed: invalid mode '$mode' for $path" >&2; return 1; }
  if [[ $(( 8#$mode & 8#022 )) -ne 0 ]]; then
    echo "Recovery check failed: $path has unsafe write permissions ($mode)" >&2
    return 1
  fi
  return 0
}

validate_authorized_pub_file() {
  local pub_path="$1"
  [[ -f $pub_path && ! -L $pub_path ]] || {
    echo "Recovery check failed: missing regular key file $pub_path" >&2
    return 1
  }
  /usr/bin/python3 -I -B - "$pub_path" <<'PY' || return 1
import base64, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

pub_path = Path(sys.argv[1])
has_primary = False
has_recovery = False
for raw in pub_path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    parts = line.split()
    Ed25519PublicKey.from_public_bytes(base64.b64decode(parts[0]))
    tag = parts[1].lower() if len(parts) > 1 else ""
    if tag == "recovery":
        has_recovery = True
    else:
        has_primary = True
if not (has_primary and has_recovery):
    sys.stderr.write("Recovery check failed: authorized.pub must include both primary and recovery Ed25519 keys\n")
    sys.exit(1)
PY
  return 0
}

resolve_user_vault_path() {
  local target_user="${1:-}"
  if [[ -n ${VAULT_PATH_OVERRIDE:-} ]]; then
    printf '%s' "$VAULT_PATH_OVERRIDE"
    return 0
  fi
  if [[ -z $target_user && -n ${SUDO_USER:-} && ${SUDO_USER} != "root" ]]; then
    target_user="$SUDO_USER"
  fi
  if [[ -z $target_user ]]; then
    return 0
  fi
  local user_home
  user_home=$(/usr/bin/python3 -I -B -c 'import pwd, sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "$target_user" 2>/dev/null) || return 1
  printf '%s/.local/share/keyhole/vault.enc' "$user_home"
  return 0
}

validate_vault_matches_authorized_pub() {
  local pub_path="$1"
  local vault_path="$2"
  [[ -f $pub_path && ! -L $pub_path ]] || {
    echo "Recovery check failed: missing regular key file $pub_path" >&2
    return 1
  }
  [[ -f $vault_path && ! -L $vault_path ]] || {
    echo "Recovery check failed: missing regular recovery vault $vault_path" >&2
    return 1
  }
  /usr/bin/python3 -I -B - "$pub_path" "$vault_path" <<'PY' || return 1
import base64, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

pub_path = Path(sys.argv[1])
vault_path = Path(sys.argv[2])

vault = json.loads(vault_path.read_text(encoding="utf-8"))
if not isinstance(vault, dict) or vault.get("version") != 1:
    sys.stderr.write(f"Recovery check failed: invalid or unsupported vault format at {vault_path}\n")
    sys.exit(1)

want_primary = str(vault.get("primary_public_b64", "")).strip()
want_recovery = str(vault.get("recovery_public_b64", "")).strip()
if not want_primary or not want_recovery:
    sys.stderr.write(f"Recovery check failed: vault {vault_path} is missing primary or recovery public keys\n")
    sys.exit(1)

Ed25519PublicKey.from_public_bytes(base64.b64decode(want_primary))
Ed25519PublicKey.from_public_bytes(base64.b64decode(want_recovery))

found_primary = False
found_recovery = False
for raw in pub_path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    parts = line.split()
    tok = parts[0]
    Ed25519PublicKey.from_public_bytes(base64.b64decode(tok))
    tag = parts[1].lower() if len(parts) > 1 else ""
    if tok == want_primary and tag != "recovery":
        found_primary = True
    if tok == want_recovery and tag == "recovery":
        found_recovery = True

if not (found_primary and found_recovery):
    sys.stderr.write(
        f"Recovery check failed: installed keys in {pub_path} do not match current recovery vault {vault_path} "
        f"(primary_match={found_primary}, recovery_match={found_recovery})\n"
    )
    sys.exit(1)
PY
  return 0
}

build_union_authorized_pub() {
  local old_pub="$1"
  local new_pub="$2"
  local out_pub="$3"
  /usr/bin/python3 -I -B - "$old_pub" "$new_pub" "$out_pub" <<'PY' || return 1
import base64, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

old_path, new_path, out_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
seen = set()
lines = ["# Keyhole transitional union authorized Ed25519 public keys (root-owned)"]
for src in (old_path, new_path):
    if not src.is_file() or src.is_symlink():
        continue
    for raw in src.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        tok = parts[0]
        Ed25519PublicKey.from_public_bytes(base64.b64decode(tok))
        tag = parts[1].lower() if len(parts) > 1 else "primary"
        key = (tok, tag)
        if key not in seen:
            seen.add(key)
            lines.append(f"{tok} {tag}")
out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
  chmod 0644 "$out_pub" || return 1
  return 0
}

promote_user_vault_atomically() {
  local src_vault="$1"
  local dst_vault="$2"
  local target_user="${3:-}"
  [[ -f $src_vault && ! -L $src_vault ]] || {
    echo "Vault promotion failed: missing regular source vault $src_vault" >&2
    return 1
  }
  local dst_dir
  dst_dir="$(dirname "$dst_vault")"
  [[ -d $dst_dir && ! -L $dst_dir ]] || {
    echo "Vault promotion failed: missing non-symlink vault directory $dst_dir" >&2
    return 1
  }
  if [[ -L $dst_vault ]]; then
    echo "Vault promotion failed: refusing symlink destination $dst_vault" >&2
    return 1
  fi

  local owner_uid owner_gid
  if [[ $(id -u) -eq 0 && -n $target_user ]]; then
    owner_uid=$(id -u "$target_user") || return 1
    owner_gid=$(id -g "$target_user") || return 1
    local dir_uid
    dir_uid=$(stat -c '%u' "$dst_dir") || return 1
    [[ $dir_uid -eq $owner_uid ]] || {
      echo "Vault promotion failed: $dst_dir is not owned by $target_user" >&2
      return 1
    }
    if [[ -f $dst_vault ]]; then
      local cur_uid
      cur_uid=$(stat -c '%u' "$dst_vault") || return 1
      [[ $cur_uid -eq $owner_uid ]] || {
        echo "Vault promotion failed: $dst_vault is not owned by $target_user" >&2
        return 1
      }
    fi
  else
    owner_uid=$(stat -c '%u' "$dst_dir") || return 1
    owner_gid=$(stat -c '%g' "$dst_dir") || return 1
  fi

  /usr/bin/python3 -I -B - "$src_vault" "$dst_vault" "$owner_uid" "$owner_gid" <<'PY' || return 1
import os, stat, sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
uid = int(sys.argv[3])
gid = int(sys.argv[4])

src_fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st = os.fstat(src_fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Source vault is not a regular file")
    if st.st_size > 1024 * 1024:
        raise ValueError("Source vault exceeds size limit")
    data = os.read(src_fd, st.st_size + 1)
finally:
    os.close(src_fd)

tmp = dst.with_name(f".{dst.name}.new.{os.getpid()}")
tmp_fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(tmp_fd, view[written:])
        if n <= 0:
            raise OSError("Short write promoting vault")
        written += n
    os.fchmod(tmp_fd, 0o600)
    if os.geteuid() == 0:
        os.fchown(tmp_fd, uid, gid)
    os.fsync(tmp_fd)
finally:
    os.close(tmp_fd)

os.replace(str(tmp), str(dst))
dfd = os.open(str(dst.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
try:
    os.fsync(dfd)
finally:
    os.close(dfd)
PY
  return 0
}

verify_stack_handshake() {
  local elevate_bin="$1"
  local lib_dir="$2"
  [[ -f $elevate_bin && ! -L $elevate_bin ]] || {
    echo "Compatibility check failed: missing verifier $elevate_bin" >&2
    return 1
  }
  [[ -d $lib_dir && ! -L $lib_dir ]] || {
    echo "Compatibility check failed: missing library dir $lib_dir" >&2
    return 1
  }
  /usr/bin/python3 -I -B - "$elevate_bin" "$lib_dir" <<'PY' || return 1
import os
import subprocess
import sys
import tempfile
from pathlib import Path

elevate_bin = sys.argv[1]
lib_dir = sys.argv[2]
sys.path.insert(0, lib_dir)

from keyhole_core.crypto import generate_ed25519_keypair
from keyhole_core.elevate_client import ELEVATE_PROTOCOL_VERSION, OneShotSignerServer
from keyhole_core.vault import authorized_pub_contents

# 1. Verify protocol version matches between verifier binary and recovery client library.
ver_proc = subprocess.run(
    ["/usr/bin/python3", "-IB", elevate_bin, "--protocol-version"],
    capture_output=True,
    text=True,
    timeout=5.0,
    check=False,
)
if ver_proc.returncode != 0 or ver_proc.stdout.strip() != str(ELEVATE_PROTOCOL_VERSION):
    sys.stderr.write(
        f"Compatibility check failed: verifier protocol version mismatch "
        f"(got rc={ver_proc.returncode} out={ver_proc.stdout.strip()!r}, expected {ELEVATE_PROTOCOL_VERSION})\n"
    )
    sys.exit(1)

# 2. Run a real end-to-end bound handshake using an ephemeral Ed25519 keypair.
kp = generate_ed25519_keypair()
rec = generate_ed25519_keypair()
with tempfile.TemporaryDirectory(prefix="keyhole-selftest-") as td:
    root = Path(td)
    os.chmod(root, 0o700)
    pub_file = root / "authorized.pub"
    pub_file.write_text(authorized_pub_contents(kp.public_b64(), rec.public_b64()), encoding="utf-8")
    os.chmod(pub_file, 0o600)
    sock_dir = root / "socks"
    sock_dir.mkdir(mode=0o700)

    signer = OneShotSignerServer(
        rec.private_bytes,
        sock_dir=sock_dir,
        timeout=5.0,
        expected_peer_uid=os.geteuid(),
    )
    sock_path = signer.start()
    child_env = os.environ.copy()
    child_env.pop("SUDO_UID", None)
    child_env.pop("SUDO_USER", None)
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
        env=child_env,
    )
    if not signer.bind_ancestor_pid(proc.pid):
        proc.terminate()
        proc.wait(timeout=2.0)
        sys.stderr.write(f"Compatibility check failed: {signer.error}\n")
        sys.exit(1)
    out, err = proc.communicate(timeout=8.0)
    ok = signer.wait(timeout=3.0)
    if proc.returncode != 0 or "SELF_TEST_OK" not in out or not ok:
        sys.stderr.write(
            f"Compatibility check failed: handshake self-test failed "
            f"(rc={proc.returncode}, verified={ok}, err={err.strip() or signer.error})\n"
        )
        sys.exit(1)
PY
  return 0
}

# Resolve and validate the active release tree under $LIB_DST/current (or legacy $LIB_DST/keyhole_core).
resolve_and_verify_active_lib_dir() {
  assert_root_owned_safe "$LIB_DST" d || return 1

  local active_dir=""
  if [[ -L "$LIB_DST/current" ]]; then
    assert_root_owned_safe "$LIB_DST/releases" d || return 1
    local expected_uid link_uid
    expected_uid="$(_expected_owner_uid)"
    link_uid=$(stat -c '%u' "$LIB_DST/current") || { echo "Recovery check failed: cannot stat $LIB_DST/current" >&2; return 1; }
    [[ $link_uid =~ ^[0-9]+$ && $link_uid -eq $expected_uid ]] || {
      echo "Recovery check failed: $LIB_DST/current is not owned by uid $expected_uid" >&2
      return 1
    }
    local rel_real releases_real
    rel_real="$(readlink -f "$LIB_DST/current")" || return 1
    releases_real="$(readlink -f "$LIB_DST/releases")" || return 1
    [[ -n $rel_real && "$(dirname "$rel_real")" == "$releases_real" ]] || {
      echo "Recovery check failed: active release escapes $LIB_DST/releases" >&2
      return 1
    }
    assert_root_owned_safe "$rel_real" d || return 1
    assert_root_owned_safe "$rel_real/keyhole-elevate" f || return 1
    active_dir="$rel_real"
  else
    active_dir="$LIB_DST"
  fi

  assert_root_owned_safe "$active_dir/keyhole_core" d || return 1
  assert_root_owned_safe "$active_dir/keyhole_core/cli.py" f || return 1

  local entry
  local scan_root="$active_dir/keyhole_core"
  if [[ -L "$LIB_DST/current" ]]; then
    scan_root="$active_dir"
  fi
  while IFS= read -r -d '' entry; do
    if [[ -L $entry ]]; then
      echo "Recovery check failed: unexpected symlink inside $active_dir: $entry" >&2
      return 1
    elif [[ -d $entry ]]; then
      assert_root_owned_safe "$entry" d || return 1
    elif [[ -f $entry ]]; then
      assert_root_owned_safe "$entry" f || return 1
    else
      echo "Recovery check failed: unexpected entry inside $active_dir: $entry" >&2
      return 1
    fi
  done < <(find "$scan_root" -mindepth 1 -print0) || return 1

  ACTIVE_LIB_DIR="$active_dir"
  return 0
}

verify_recovery_available() {
  local target_user="${1:-${TARGET_USER:-}}"
  local require_vault_match="${2:-0}"

  assert_root_owned_safe "$ELEVATE_DST" f || return 1
  assert_root_owned_safe "$CLI_DST" f || return 1
  local ACTIVE_LIB_DIR=""
  resolve_and_verify_active_lib_dir || return 1
  assert_root_owned_safe "$ETC_DIR" d || return 1
  assert_root_owned_safe "$AUTH_PUB_DST" f || return 1
  assert_root_owned_safe "$SUDOERS_BASE" f || return 1

  validate_authorized_pub_file "$AUTH_PUB_DST" || return 1

  # Confirm installed keys actually match the user's current recovery vault (not just syntax!).
  local vault_file=""
  vault_file="$(resolve_user_vault_path "$target_user")" || {
    echo "Recovery check failed: cannot resolve recovery vault path for user '$target_user'" >&2
    return 1
  }
  if [[ -n $vault_file ]]; then
    if [[ -f $vault_file || $require_vault_match -eq 1 || -f $SUDOERS_STRICT ]]; then
      validate_vault_matches_authorized_pub "$AUTH_PUB_DST" "$vault_file" || return 1
    fi
  elif [[ $require_vault_match -eq 1 || -f $SUDOERS_STRICT ]]; then
    echo "Recovery check failed: cannot verify vault-to-key match without target user or --vault" >&2
    return 1
  fi

  # Confirm base sudoers drop-in is valid.
  visudo -cf "$SUDOERS_BASE" >/dev/null || {
    echo "Recovery check failed: $SUDOERS_BASE failed visudo validation" >&2
    return 1
  }

  # Confirm both root-owned executables run cleanly under python3 -IB.
  "$CLI_DST" recover --help >/dev/null || {
    echo "Recovery check failed: $CLI_DST recover --help failed" >&2
    return 1
  }
  /usr/bin/python3 -IB "$ELEVATE_DST" --help >/dev/null || {
    echo "Recovery check failed: $ELEVATE_DST --help failed" >&2
    return 1
  }

  # Confirm installed verifier and active recovery library speak a compatible bound handshake.
  verify_stack_handshake "$ELEVATE_DST" "$ACTIVE_LIB_DIR" || return 1
  return 0
}

_atomic_switch_current() {
  local target_rel="$1"
  local tmp_link="$LIB_DST/.current.next.$$"
  rm -f "$tmp_link" || return 1
  ln -s "$target_rel" "$tmp_link" || return 1
  _chown_symlink_root "$tmp_link" || { rm -f "$tmp_link"; return 1; }
  mv -Tf "$tmp_link" "$LIB_DST/current" || { rm -f "$tmp_link"; return 1; }
  fsync_dir_strict "$LIB_DST" || return 1
  return 0
}

_verify_live_post_activation() {
  local target_user="${1:-${TARGET_USER:-}}"
  local require_vault_match="${2:-0}"

  if [[ -f $AUTH_PUB_DST && -f $SUDOERS_BASE ]]; then
    verify_recovery_available "$target_user" "$require_vault_match" || return 1
    return 0
  fi
  assert_root_owned_safe "$ELEVATE_DST" f || return 1
  assert_root_owned_safe "$CLI_DST" f || return 1
  local ACTIVE_LIB_DIR=""
  resolve_and_verify_active_lib_dir || return 1
  if [[ -f $SUDOERS_BASE ]]; then
    assert_root_owned_safe "$SUDOERS_BASE" f || return 1
    visudo -cf "$SUDOERS_BASE" >/dev/null || return 1
  fi
  "$CLI_DST" recover --help >/dev/null || return 1
  verify_stack_handshake "$ELEVATE_DST" "$ACTIVE_LIB_DIR" || return 1
  return 0
}

# Stage an immutable versioned release, verify live handshake compatibility and vault-to-key
# correspondence before switching, switch verifier + recovery CLI/library atomically via
# /usr/local/lib/keyhole/current, rotate keys via a transitional union window before promoting
# vault.enc.pending -> vault.enc, keep a working recovery path through interruptions, and
# retain the prior stack + backups until EITHER activation OR rollback has been verified.
coordinated_upgrade_stack() {
  local pub_src="${1:-}"
  local base_rule="${2:-}"
  local pending_vault="${3:-}"
  local target_user="${4:-${TARGET_USER:-}}"

  [[ -f $ELEVATE_SRC && ! -L $ELEVATE_SRC ]] || { echo "Missing verifier source: $ELEVATE_SRC" >&2; return 1; }
  [[ -d $CORE_SRC && ! -L $CORE_SRC ]] || { echo "Missing core library source: $CORE_SRC" >&2; return 1; }

  local vault_dst=""
  vault_dst="$(resolve_user_vault_path "$target_user")" || {
    echo "Failed to resolve recovery vault path for user '$target_user'" >&2
    return 1
  }

  local require_vault_match=0
  if [[ -f $SUDOERS_STRICT || -n $pending_vault ]]; then
    require_vault_match=1
  fi

  if [[ -n $pending_vault ]]; then
    [[ -n $pub_src ]] || { echo "Rotating a pending vault requires --pub <authorized.pub.pending>" >&2; return 1; }
    [[ -n $vault_dst ]] || { echo "Rotating a pending vault requires --user or --vault" >&2; return 1; }
    [[ -f $pending_vault && ! -L $pending_vault ]] || { echo "Invalid pending vault: $pending_vault" >&2; return 1; }
    local pending_dir dst_dir
    pending_dir="$(readlink -f "$(dirname "$pending_vault")")" || return 1
    dst_dir="$(readlink -f "$(dirname "$vault_dst")")" || return 1
    [[ $pending_dir == "$dst_dir" ]] || {
      echo "Refusing pending vault outside user's Keyhole data directory ($dst_dir)" >&2
      return 1
    }
    validate_authorized_pub_file "$pub_src" || return 1
    validate_vault_matches_authorized_pub "$pub_src" "$pending_vault" || return 1
  elif [[ -n $pub_src ]]; then
    validate_authorized_pub_file "$pub_src" || return 1
    if [[ -n $vault_dst && ( -f $vault_dst || $require_vault_match -eq 1 ) ]]; then
      validate_vault_matches_authorized_pub "$pub_src" "$vault_dst" || return 1
    elif [[ $require_vault_match -eq 1 ]]; then
      echo "Refusing key update under Strict Mode without verifiable recovery vault (--user or --vault)." >&2
      return 1
    fi
  elif [[ -f $AUTH_PUB_DST ]]; then
    validate_authorized_pub_file "$AUTH_PUB_DST" || return 1
    if [[ -n $vault_dst && ( -f $vault_dst || $require_vault_match -eq 1 ) ]]; then
      validate_vault_matches_authorized_pub "$AUTH_PUB_DST" "$vault_dst" || return 1
    elif [[ $require_vault_match -eq 1 ]]; then
      echo "Refusing upgrade under Strict Mode without verifiable recovery vault (--user or --vault)." >&2
      return 1
    fi
  fi

  local lib_parent releases_dir
  lib_parent="$(dirname "$LIB_DST")"
  releases_dir="$LIB_DST/releases"
  _install_dir 0755 "$lib_parent" || return 1
  _install_dir 0755 "$LIB_DST" || return 1
  _install_dir 0755 "$releases_dir" || return 1
  _install_dir 0755 "$(dirname "$ELEVATE_DST")" || return 1
  _install_dir 0755 "$(dirname "$CLI_DST")" || return 1
  _install_dir 0755 "$ETC_DIR" || return 1

  local stage backup new_rel new_rel_name
  stage="$(mktemp -d "$lib_parent/.keyhole-stage-XXXXXX")" || return 1
  backup="$(mktemp -d "$lib_parent/.keyhole-backup-XXXXXX")" || { rm -rf "$stage"; return 1; }
  chmod 0700 "$backup"
  new_rel="$(mktemp -d "$releases_dir/rev-XXXXXX")" || { rm -rf "$stage" "$backup"; return 1; }
  chmod 0755 "$new_rel"
  new_rel_name="$(basename "$new_rel")"

  # 1. Build immutable candidate release inside $LIB_DST/releases/rev-XXXXXX (ZERO live edits).
  if ! _install_file 0755 "$ELEVATE_SRC" "$new_rel/keyhole-elevate"; then
    rm -rf "$stage" "$backup" "$new_rel"
    return 1
  fi
  if ! _install_dir 0755 "$new_rel/keyhole_core"; then
    rm -rf "$stage" "$backup" "$new_rel"
    return 1
  fi
  while IFS= read -r -d '' rel; do
    local src="$CORE_SRC/$rel"
    local dst="$new_rel/keyhole_core/$rel"
    if ! (_install_dir 0755 "$(dirname "$dst")" && _install_file 0644 "$src" "$dst"); then
      rm -rf "$stage" "$backup" "$new_rel"
      return 1
    fi
  done < <(cd "$CORE_SRC" && find . -type f -name '*.py' ! -path '*/__pycache__/*' -print0)
  _chown_tree_root "$new_rel"
  chmod 0755 "$new_rel"

  # Stage immutable dispatchers and optional base sudoers file.
  if ! (_write_elevate_dispatcher "$stage/elevate-dispatcher" && _write_cli_dispatcher "$stage/cli-dispatcher"); then
    rm -rf "$stage" "$backup" "$new_rel"
    return 1
  fi
  if [[ -n $base_rule ]]; then
    printf '%s\n' "$base_rule" > "$stage/sudoers-base"
    chmod 0440 "$stage/sudoers-base"
    if ! visudo -cf "$stage/sudoers-base" >/dev/null; then
      echo "Staged base sudoers rule failed visudo validation; aborting before modifying system." >&2
      rm -rf "$stage" "$backup" "$new_rel"
      return 1
    fi
  fi

  # 2. Pre-commit compatibility verification: confirm staged verifier + staged library complete
  #    a live end-to-end bound handshake BEFORE touching any live pointer or file.
  if ! verify_stack_handshake "$new_rel/keyhole-elevate" "$new_rel"; then
    echo "Refusing upgrade: staged verifier and recovery client failed compatibility check." >&2
    rm -rf "$stage" "$backup" "$new_rel"
    return 1
  fi

  # 2b. Make the ENTIRE staged replacement release (verifier, every library file, every subdir,
  #     $new_rel, $releases_dir, $LIB_DST, and $lib_parent) durably synced to disk BEFORE
  #     publishing $LIB_DST/current so power loss cannot preserve the pointer while losing files!
  if ! (fsync_tree_strict "$new_rel" && fsync_dir_strict "$LIB_DST" && fsync_dir_strict "$lib_parent"); then
    echo "Refusing upgrade: failed to durably flush staged release tree before activation." >&2
    rm -rf "$stage" "$backup" "$new_rel"
    return 1
  fi

  # 3. Snapshot prior live state (prior release + backup retained until activation or rollback is verified).
  local had_current=0 prev_current_target="" prev_rel_abs=""
  local had_elevate=0 had_cli=0 had_pub=0 had_sudoers=0 had_strict=0 had_legacy_core=0 had_vault=0
  local need_dispatcher_install=0 strict_suspended=0 vault_promotion_attempted=0 vault_promoted=0 has_union_pub=0

  if [[ -L "$LIB_DST/current" ]]; then
    prev_current_target="$(readlink "$LIB_DST/current")" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    prev_rel_abs="$(readlink -f "$LIB_DST/current" 2>/dev/null || true)"
    had_current=1
  fi
  if [[ -d "$LIB_DST/keyhole_core" && ! -L "$LIB_DST/keyhole_core" ]]; then
    had_legacy_core=1
  fi
  if [[ -f $ELEVATE_DST && ! -L $ELEVATE_DST ]]; then
    cp -p "$ELEVATE_DST" "$backup/keyhole-elevate" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    had_elevate=1
  fi
  if [[ -f $CLI_DST && ! -L $CLI_DST ]]; then
    cp -p "$CLI_DST" "$backup/keyhole" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    had_cli=1
  fi
  if [[ -f $AUTH_PUB_DST && ! -L $AUTH_PUB_DST ]]; then
    cp -p "$AUTH_PUB_DST" "$backup/authorized.pub" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    had_pub=1
  fi
  if [[ -f $SUDOERS_BASE && ! -L $SUDOERS_BASE ]]; then
    cp -p "$SUDOERS_BASE" "$backup/sudoers-base" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    had_sudoers=1
  fi
  if [[ -f $SUDOERS_STRICT && ! -L $SUDOERS_STRICT ]]; then
    cp -p "$SUDOERS_STRICT" "$backup/sudoers-strict" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    had_strict=1
  fi
  if [[ -n $pending_vault && -n $vault_dst && -f $vault_dst && ! -L $vault_dst ]]; then
    cp -p "$vault_dst" "$backup/vault.enc" || { rm -rf "$stage" "$backup" "$new_rel"; return 1; }
    had_vault=1
  fi

  # Pre-build transitional union authorized.pub (old keys U new keys) before live activation.
  if [[ -n $pub_src && $had_pub -eq 1 ]]; then
    if ! build_union_authorized_pub "$backup/authorized.pub" "$pub_src" "$stage/authorized.pub.union"; then
      rm -rf "$stage" "$backup" "$new_rel"
      return 1
    fi
    has_union_pub=1
  fi

  # Durably flush the backup snapshot before modifying any live system path.
  if ! fsync_tree_strict "$backup"; then
    echo "Refusing upgrade: failed to durably flush backup snapshot before activation." >&2
    rm -rf "$stage" "$backup" "$new_rel"
    return 1
  fi

  if [[ $had_elevate -ne 1 || $had_cli -ne 1 ]] ||
     ! cmp -s "$ELEVATE_DST" "$stage/elevate-dispatcher" ||
     ! cmp -s "$CLI_DST" "$stage/cli-dispatcher"; then
    need_dispatcher_install=1
  fi

  # Verified rollback: checks EVERY restore step (never ignores failures), keeps transitional
  # union keys durably installed until the actual on-disk vault generation is verified restored,
  # and retains $backup + prior release unless rollback completes cleanly AND passes verification.
  _rollback_upgrade() {
    echo "Upgrade failed — attempting verified rollback to previous Keyhole stack." >&2
    rm -f "$ELEVATE_DST.new" "$CLI_DST.new" "$AUTH_PUB_DST.new" "$SUDOERS_BASE.new" "$SUDOERS_STRICT.new"
    local rollback_ok=1
    local vault_matches_prior=1

    # Whenever vault promotion was attempted (even if promote_user_vault_atomically failed on dir
    # fsync AFTER os.replace!), ensure transitional union keys stay durably active while we inspect
    # and restore the actual on-disk vault generation. Never narrow authorized.pub back to old keys
    # unless the on-disk vault is verified to match the prior generation!
    if [[ $vault_promotion_attempted -eq 1 ]]; then
      if [[ $has_union_pub -eq 1 ]]; then
        install_file_durable 0644 "$stage/authorized.pub.union" "$AUTH_PUB_DST" || rollback_ok=0
      fi
      if [[ $had_vault -eq 1 ]]; then
        if ! cmp -s "$backup/vault.enc" "$vault_dst" 2>/dev/null; then
          promote_user_vault_atomically "$backup/vault.enc" "$vault_dst" "$target_user" || rollback_ok=0
        fi
        if [[ $rollback_ok -ne 1 ]] || ! cmp -s "$backup/vault.enc" "$vault_dst" 2>/dev/null ||
           ([[ $had_pub -eq 1 ]] && ! validate_vault_matches_authorized_pub "$backup/authorized.pub" "$vault_dst" 2>/dev/null); then
          vault_matches_prior=0
          rollback_ok=0
        fi
      else
        if [[ -e $vault_dst ]]; then
          rm -f "$vault_dst" || rollback_ok=0
        fi
        if [[ -e $vault_dst ]]; then
          vault_matches_prior=0
          rollback_ok=0
        fi
      fi
    fi

    if [[ $had_current -eq 1 ]]; then
      _atomic_switch_current "$prev_current_target" || rollback_ok=0
    elif [[ -L "$LIB_DST/current" ]]; then
      (rm -f "$LIB_DST/current" && fsync_dir_strict "$LIB_DST") || rollback_ok=0
    fi

    if [[ $need_dispatcher_install -eq 1 ]]; then
      if [[ $had_elevate -eq 1 ]]; then
        install_file_durable 0755 "$backup/keyhole-elevate" "$ELEVATE_DST" || rollback_ok=0
      else
        rm -f "$ELEVATE_DST" || rollback_ok=0
      fi
      if [[ $had_cli -eq 1 ]]; then
        install_file_durable 0755 "$backup/keyhole" "$CLI_DST" || rollback_ok=0
      else
        rm -f "$CLI_DST" || rollback_ok=0
      fi
    fi

    # Only remove the new key set (narrowing authorized.pub back to $backup/authorized.pub)
    # AFTER verifying the actual on-disk vault matches the prior generation!
    if [[ -n $pub_src && $vault_matches_prior -eq 1 ]]; then
      if [[ $had_pub -eq 1 ]]; then
        install_file_durable 0644 "$backup/authorized.pub" "$AUTH_PUB_DST" || rollback_ok=0
      else
        rm -f "$AUTH_PUB_DST" || rollback_ok=0
      fi
    elif [[ -n $pub_src && $vault_matches_prior -ne 1 ]]; then
      echo "On-disk vault generation could not be restored to prior keys; preserving transitional union keys in $AUTH_PUB_DST." >&2
    fi

    if [[ -n $base_rule ]]; then
      if [[ $had_sudoers -eq 1 ]]; then
        install_file_durable 0440 "$backup/sudoers-base" "$SUDOERS_BASE" || rollback_ok=0
      else
        rm -f "$SUDOERS_BASE" || rollback_ok=0
      fi
    fi

    # Verify rollback integrity (including vault-to-key match!) BEFORE deleting backups or retaining Strict Mode.
    local rollback_verified=0
    if [[ $rollback_ok -eq 1 ]]; then
      if [[ $had_elevate -eq 0 && $had_cli -eq 0 ]]; then
        rollback_verified=1
      elif [[ $had_current -eq 1 ]]; then
        if _verify_live_post_activation "$target_user" "$require_vault_match"; then
          rollback_verified=1
        fi
      elif [[ $had_elevate -eq 1 && $had_cli -eq 1 ]]; then
        if assert_root_owned_safe "$ELEVATE_DST" f &&
           assert_root_owned_safe "$CLI_DST" f &&
           ([[ $had_pub -eq 0 ]] || validate_authorized_pub_file "$AUTH_PUB_DST") &&
           ([[ $had_pub -eq 0 || -z $vault_dst || ! -f $vault_dst ]] || validate_vault_matches_authorized_pub "$AUTH_PUB_DST" "$vault_dst") &&
           ([[ $had_sudoers -eq 0 ]] || visudo -cf "$SUDOERS_BASE" >/dev/null); then
          rollback_verified=1
        fi
      fi
    fi

    if [[ $rollback_verified -eq 1 ]]; then
      if [[ $strict_suspended -eq 1 && $had_strict -eq 1 ]]; then
        if visudo -cf "$backup/sudoers-strict" >/dev/null &&
           install_file_durable 0440 "$backup/sudoers-strict" "$SUDOERS_STRICT"; then
          :
        else
          echo "Rollback restored binaries, but failed to restore Strict Mode; retaining backup at $backup." >&2
          rm -rf "$stage"
          return 1
        fi
      fi
      rm -rf "$stage" "$backup" "$new_rel"
      echo "Rollback verified; previous working Keyhole stack restored." >&2
    else
      # Never retain Strict Mode when rollback could not verify matching recovery keys!
      if [[ -f $SUDOERS_STRICT ]]; then
        rm -f "$SUDOERS_STRICT" || true
        fsync_dir_strict "$(dirname "$SUDOERS_STRICT")" || true
        echo "Strict Mode disabled because rollback could not be verified; normal sudo restored." >&2
      elif [[ $strict_suspended -eq 1 ]]; then
        echo "Strict Mode remains temporarily disabled so normal sudo is available." >&2
      fi
      echo "Rollback could not be verified — retaining backup at $backup and prior release for manual recovery." >&2
      rm -rf "$stage"
    fi
    return 1
  }

  # 4. If Strict Mode is active during a one-time legacy dispatcher install, durably suspend
  #    Strict Mode across the non-atomic legacy switch so an interruption (SIGKILL/power loss)
  #    still leaves working normal sudo. Once dispatchers are installed, release switches are
  #    a single durable atomic rename() of $LIB_DST/current and key rotations use a durable
  #    transitional union authorized.pub so recovery stays working at every step.
  if [[ $had_strict -eq 1 && $need_dispatcher_install -eq 1 ]]; then
    if ! (rm -f "$SUDOERS_STRICT" && fsync_dir_strict "$(dirname "$SUDOERS_STRICT")"); then
      echo "Failed to safely suspend Strict Mode before legacy migration; aborting untouched." >&2
      rm -rf "$stage" "$backup" "$new_rel"
      return 1
    fi
    strict_suspended=1
  fi

  # 5. Live activation (staged release $new_rel is already durably synced on disk):
  #    (a) Atomic durable symlink switch on $LIB_DST/current (+ durable dispatchers/sudoers if needed)
  #    (b) Durable transitional union authorized.pub (accepts BOTH old and new keys)
  #    (c) Durable atomic promotion of vault.enc.pending -> vault.enc
  #    (d) Verify on-disk vault generation, then durably narrow authorized.pub to new keys only
  local commit_ok=1
  if ! _atomic_switch_current "releases/$new_rel_name"; then
    commit_ok=0
  fi
  if [[ $commit_ok -eq 1 && $need_dispatcher_install -eq 1 ]]; then
    if ! install_file_durable 0755 "$stage/elevate-dispatcher" "$ELEVATE_DST"; then
      commit_ok=0
    fi
    if [[ $commit_ok -eq 1 ]]; then
      if ! install_file_durable 0755 "$stage/cli-dispatcher" "$CLI_DST"; then
        commit_ok=0
      fi
    fi
  fi
  if [[ $commit_ok -eq 1 && -n $base_rule ]]; then
    if ! (_install_dir 0755 "$(dirname "$SUDOERS_BASE")" && install_file_durable 0440 "$stage/sudoers-base" "$SUDOERS_BASE"); then
      commit_ok=0
    fi
  fi
  if [[ $commit_ok -eq 1 && -n $pub_src ]]; then
    if [[ -n $pending_vault ]]; then
      # Phase 5b: DURABLY install transitional union keys (old U new, file + dir fsync barrier)
      # BEFORE attempting to promote vault.enc.pending -> vault.enc.
      if [[ $has_union_pub -eq 1 ]]; then
        if ! install_file_durable 0644 "$stage/authorized.pub.union" "$AUTH_PUB_DST"; then
          commit_ok=0
        fi
      else
        if ! install_file_durable 0644 "$pub_src" "$AUTH_PUB_DST"; then
          commit_ok=0
        fi
      fi
      # Phase 5c: durably promote vault.enc.pending -> vault.enc while BOTH key sets are durable.
      # Mark vault_promotion_attempted BEFORE calling promote so any post-replace fsync failure
      # is still inspected and restored by rollback!
      if [[ $commit_ok -eq 1 ]]; then
        vault_promotion_attempted=1
        if promote_user_vault_atomically "$pending_vault" "$vault_dst" "$target_user"; then
          vault_promoted=1
        else
          commit_ok=0
        fi
      fi
      # Verify the actual on-disk vault generation matches $pub_src BEFORE removing old keys!
      if [[ $commit_ok -eq 1 ]]; then
        if ! validate_vault_matches_authorized_pub "$pub_src" "$vault_dst"; then
          commit_ok=0
        fi
      fi
    fi
    # Phase 5d: durably install final authorized.pub (new keys matching verified on-disk vault.enc).
    if [[ $commit_ok -eq 1 ]]; then
      if ! install_file_durable 0644 "$pub_src" "$AUTH_PUB_DST"; then
        commit_ok=0
      fi
    fi
  fi

  if [[ $commit_ok -ne 1 ]]; then
    _rollback_upgrade
    return 1
  fi

  # 6. Post-activation verification on LIVE paths — verifies BOTH handshake compatibility AND
  #    that installed authorized.pub matches the user's live recovery vault (rolls back on failure!).
  if ! _verify_live_post_activation "$target_user" "$require_vault_match"; then
    _rollback_upgrade
    return 1
  fi

  # Re-enable Strict Mode ONLY AFTER live activation & vault-to-key verification passed.
  if [[ $strict_suspended -eq 1 && $had_strict -eq 1 ]]; then
    if ! (visudo -cf "$backup/sudoers-strict" >/dev/null &&
          install_file_durable 0440 "$backup/sudoers-strict" "$SUDOERS_STRICT"); then
      echo "Upgrade verified, but re-enabling Strict Mode failed; normal sudo remains active and backup retained at $backup." >&2
      rm -rf "$stage"
      return 1
    fi
  fi

  # 7. Only AFTER verified activation (and Strict Mode restoration), prune superseded files & backup.
  if [[ $vault_promoted -eq 1 && -f $pending_vault && ! -L $pending_vault ]]; then
    rm -f "$pending_vault"
  fi
  if [[ $had_current -eq 1 && -n $prev_rel_abs && "$prev_rel_abs" != "$new_rel" && "$(dirname "$prev_rel_abs")" == "$(readlink -f "$releases_dir")" ]]; then
    rm -rf "$prev_rel_abs"
  fi
  if [[ $had_legacy_core -eq 1 ]]; then
    rm -rf "$LIB_DST/keyhole_core"
  fi
  rm -rf "$stage" "$backup"
  return 0
}

main() {
  local cmd="${1:-}"
  shift || true

  case "$cmd" in
    install)
      require_root
      local TARGET_USER=""
      local PUB_SRC=""
      local VAULT_PATH_OVERRIDE=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --user) TARGET_USER="${2:-}"; shift 2 ;;
          --pub) PUB_SRC="${2:-}"; shift 2 ;;
          --vault) VAULT_PATH_OVERRIDE="${2:-}"; shift 2 ;;
          *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
      done
      [[ -n $TARGET_USER ]] || { echo "--user is required" >&2; exit 1; }
      validate_username "$TARGET_USER"
      if [[ -n $PUB_SRC && ! -f $PUB_SRC ]]; then
        echo "Specified --pub file does not exist: $PUB_SRC" >&2
        exit 1
      fi

      local BASE_RULE
      BASE_RULE=$(cat <<EOF
# Managed by Keyhole — allow challenge-response verifier only.
Defaults!$ELEVATE_DST env_reset
$TARGET_USER ALL=(root) NOPASSWD: $ELEVATE_DST
EOF
)
      if ! coordinated_upgrade_stack "$PUB_SRC" "$BASE_RULE" "" "$TARGET_USER"; then
        exit 1
      fi
      echo "Installed and verified root-owned $ELEVATE_DST, $CLI_DST, $LIB_DST, and $SUDOERS_BASE for user $TARGET_USER."
      ;;

    update-keys)
      require_root
      local TARGET_USER=""
      local PUB_SRC=""
      local PENDING_VAULT=""
      local VAULT_PATH_OVERRIDE=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --user) TARGET_USER="${2:-}"; shift 2 ;;
          --pub) PUB_SRC="${2:-}"; shift 2 ;;
          --pending-vault) PENDING_VAULT="${2:-}"; shift 2 ;;
          --vault) VAULT_PATH_OVERRIDE="${2:-}"; shift 2 ;;
          *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
      done
      if [[ -n $TARGET_USER ]]; then
        validate_username "$TARGET_USER"
      elif [[ -n ${SUDO_USER:-} && ${SUDO_USER} != "root" ]]; then
        TARGET_USER="$SUDO_USER"
      fi
      if [[ -n $PUB_SRC ]]; then
        [[ -f $PUB_SRC ]] || { echo "Valid --pub file required: $PUB_SRC" >&2; exit 1; }
      elif [[ ! -f $AUTH_PUB_DST ]]; then
        echo "Valid --pub file required (no existing $AUTH_PUB_DST found)" >&2
        exit 1
      fi
      if ! coordinated_upgrade_stack "$PUB_SRC" "" "$PENDING_VAULT" "$TARGET_USER"; then
        exit 1
      fi
      echo "Updated and verified $ELEVATE_DST, $CLI_DST, $LIB_DST, and $AUTH_PUB_DST."
      ;;

    verify-recovery)
      require_root
      local TARGET_USER=""
      local VAULT_PATH_OVERRIDE=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --user) TARGET_USER="${2:-}"; shift 2 ;;
          --vault) VAULT_PATH_OVERRIDE="${2:-}"; shift 2 ;;
          *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
      done
      if [[ -n $TARGET_USER ]]; then
        validate_username "$TARGET_USER"
      fi
      local req_match=0
      if [[ -n $TARGET_USER || -n $VAULT_PATH_OVERRIDE ]]; then
        req_match=1
      fi
      if ! verify_recovery_available "$TARGET_USER" "$req_match"; then
        exit 1
      fi
      echo "Recovery verification passed."
      ;;

    strict)
      require_root
      local TARGET_USER=""
      local ACTION=""
      local VAULT_PATH_OVERRIDE=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --user) TARGET_USER="${2:-}"; shift 2 ;;
          --vault) VAULT_PATH_OVERRIDE="${2:-}"; shift 2 ;;
          --enable) ACTION="enable"; shift ;;
          --disable) ACTION="disable"; shift ;;
          *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
      done
      [[ -n $TARGET_USER ]] || { echo "--user is required" >&2; exit 1; }
      validate_username "$TARGET_USER"

      if [[ $ACTION == "enable" ]]; then
        if ! verify_recovery_available "$TARGET_USER" 1; then
          echo "Refusing Strict Mode: root-owned recovery stack or vault-to-key match failed verification." >&2
          exit 1
        fi
        local STRICT_RULE
        STRICT_RULE=$(cat <<EOF
# Managed by Keyhole — Strict Mode (disables normal password sudo for $TARGET_USER)
# Recovery: run '/usr/local/bin/keyhole recover' in any terminal or TTY with your offline Base32 key.
Defaults!$ELEVATE_DST env_reset
$TARGET_USER ALL=(ALL:ALL) !ALL
$TARGET_USER ALL=(root) NOPASSWD: $ELEVATE_DST
EOF
)
        install_sudoers_file "$STRICT_RULE" "$SUDOERS_STRICT"
        echo "Strict Mode ENABLED for $TARGET_USER."
      elif [[ $ACTION == "disable" ]]; then
        rm -f "$SUDOERS_STRICT"
        if [[ -d "$(dirname "$SUDOERS_STRICT")" ]]; then
          fsync_dir_strict "$(dirname "$SUDOERS_STRICT")"
        fi
        echo "Strict Mode DISABLED for $TARGET_USER (normal sudo restored)."
      else
        echo "Specify --enable or --disable" >&2
        exit 1
      fi
      ;;

    uninstall)
      require_root
      # Durably restore normal sudo BEFORE removing keyhole-elevate and recovery binaries.
      rm -f "$SUDOERS_STRICT"
      if [[ -d "$(dirname "$SUDOERS_STRICT")" ]]; then
        fsync_dir_strict "$(dirname "$SUDOERS_STRICT")"
      fi
      rm -f "$SUDOERS_BASE" "$ELEVATE_DST" "$CLI_DST"
      rm -rf "$LIB_DST" "$ETC_DIR"
      echo "Removed Keyhole privileged components."
      ;;

    -h|--help|"")
      usage
      ;;

    *)
      echo "Unknown command: $cmd" >&2
      usage
      exit 1
      ;;
  esac
}

# Only execute main when run directly (allows sourcing for unit tests).
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
