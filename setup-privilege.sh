#!/bin/bash
# Keyhole — Privileged setup helper
# Installs and upgrades root-owned /usr/local/bin/keyhole-elevate, /usr/local/bin/keyhole,
# versioned immutable releases under /usr/local/lib/keyhole/releases/ with an atomic
# /usr/local/lib/keyhole/current pointer, /etc/keyhole/authorized.pub, and manages
# Standard vs. Strict sudo mode safely via visudo-validated drop-ins.

set -euo pipefail
umask 022

REPO_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
ELEVATE_SRC="$REPO_DIR/backend/keyhole-elevate"
CORE_SRC="$REPO_DIR/backend/keyhole_core"
PRIV_OPS_SRC="$REPO_DIR/backend/keyhole_core/priv_ops.py"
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

# Shared isolated Python helper for durable fsync, key/vault checks, and atomic installs.
_priv_py() {
  [[ -f $PRIV_OPS_SRC && ! -L $PRIV_OPS_SRC ]] || { echo "Missing privileged helper: $PRIV_OPS_SRC" >&2; return 1; }
  /usr/bin/python3 -I -B "$PRIV_OPS_SRC" "$@"
}

# Atomically install a root-owned regular file with full file + dir fsync durability barrier.
install_file_durable() {
  local mode="$1" src="$2" dst="$3"
  [[ -f $src && ! -L $src ]] || { echo "Durable install failed: missing regular source $src" >&2; return 1; }
  local dst_dir; dst_dir="$(dirname "$dst")"
  [[ -d $dst_dir && ! -L $dst_dir ]] || { echo "Durable install failed: missing directory $dst_dir" >&2; return 1; }
  [[ ! -L $dst ]] || { echo "Durable install failed: refusing symlink destination $dst" >&2; return 1; }
  _priv_py install_durable "$mode" "$src" "$dst" || return 1
}

# Flush a directory's entries to stable storage; propagates any OSError.
fsync_dir_strict() {
  local dir_path="$1"
  [[ -d $dir_path && ! -L $dir_path ]] || { echo "Durable sync failed: missing directory $dir_path" >&2; return 1; }
  _priv_py fsync_dir "$dir_path" || return 1
}

# Recursively flush all regular files and directory entries under a tree (bottom-up),
# plus its parent directory, propagating every traversal, stat, open, or fsync error.
fsync_tree_strict() {
  local root_dir="$1"
  [[ -d $root_dir && ! -L $root_dir ]] || { echo "Durable sync failed: missing directory $root_dir" >&2; return 1; }
  _priv_py fsync_tree "$root_dir" || return 1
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
  [[ -f $pub_path && ! -L $pub_path ]] || { echo "Recovery check failed: missing regular key file $pub_path" >&2; return 1; }
  _priv_py validate_pub "$pub_path" || return 1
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
  [[ -n $target_user ]] || return 0
  local user_home
  user_home=$(/usr/bin/python3 -I -B -c 'import pwd, sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "$target_user" 2>/dev/null) || return 1
  printf '%s/.local/share/keyhole/vault.enc' "$user_home"
}

_resolve_vault_owner_ids() {
  local target_user="${1:-}" uid gid
  if [[ $(id -u) -eq 0 ]]; then
    if [[ -z $target_user ]]; then echo "User vault operation requires a non-root --user" >&2; return 1; fi
    if ! validate_username "$target_user"; then return 1; fi
    if ! uid=$(id -u "$target_user"); then return 1; fi
    if ! gid=$(id -g "$target_user"); then return 1; fi
    if [[ $uid -le 0 ]]; then echo "Refusing user vault operation for root user '$target_user'" >&2; return 1; fi
    printf '%s %s\n' "$uid" "$gid"
  else
    printf '%s %s\n' "$(id -u)" "$(id -g)"
  fi
}

validate_vault_matches_authorized_pub() {
  local pub_path="$1" vault_path="$2" target_user="${3:-}"
  [[ -f $pub_path && ! -L $pub_path ]] || { echo "Recovery check failed: missing regular key file $pub_path" >&2; return 1; }
  if [[ $(id -u) -ne 0 || -n $target_user ]]; then
    local owner_uid owner_gid
    read -r owner_uid owner_gid < <(_resolve_vault_owner_ids "$target_user") || return 1
    _priv_py validate_vault_match "$pub_path" "$vault_path" "$owner_uid" "$owner_gid" || return 1
  else
    _priv_py validate_vault_match "$pub_path" "$vault_path" || return 1
  fi
}

build_union_authorized_pub() {
  local old_pub="$1" new_pub="$2" out_pub="$3"
  _priv_py build_union "$old_pub" "$new_pub" "$out_pub" || return 1
  chmod 0644 "$out_pub" || return 1
}

promote_user_vault_atomically() {
  local src_vault="$1" dst_vault="$2" target_user="${3:-}" is_root_backup="${4:-0}"
  local owner_uid owner_gid
  read -r owner_uid owner_gid < <(_resolve_vault_owner_ids "$target_user") || return 1
  _priv_py user_promote_vault "$src_vault" "$dst_vault" "$owner_uid" "$owner_gid" "$is_root_backup" || return 1
}

backup_user_vault_safely() {
  local vault_dst="$1" backup_dst="$2" target_user="${3:-}"
  local owner_uid owner_gid
  read -r owner_uid owner_gid < <(_resolve_vault_owner_ids "$target_user") || return 1
  (umask 077 && _priv_py user_read_vault "$vault_dst" "$owner_uid" "$owner_gid" > "$backup_dst") || return 1
}

user_vault_matches_backup() {
  local backup_file="$1" vault_dst="$2" target_user="${3:-}"
  local owner_uid owner_gid
  read -r owner_uid owner_gid < <(_resolve_vault_owner_ids "$target_user") || return 1
  _priv_py user_read_vault "$vault_dst" "$owner_uid" "$owner_gid" 2>/dev/null | cmp -s "$backup_file" -
}

remove_user_vault_file_safely() {
  local file_path="$1" target_user="${2:-}"
  local owner_uid owner_gid
  read -r owner_uid owner_gid < <(_resolve_vault_owner_ids "$target_user") || return 1
  _priv_py user_unlink_vault "$file_path" "$owner_uid" "$owner_gid" || return 1
}

verify_stack_handshake() {
  local elevate_bin="$1" lib_dir="$2"
  [[ -f $elevate_bin && ! -L $elevate_bin ]] || { echo "Compatibility check failed: missing verifier $elevate_bin" >&2; return 1; }
  [[ -d $lib_dir && ! -L $lib_dir ]] || { echo "Compatibility check failed: missing library dir $lib_dir" >&2; return 1; }
  _priv_py verify_handshake "$elevate_bin" "$lib_dir" || return 1
}

# Resolve and validate the active release tree under $LIB_DST/current (or legacy $LIB_DST/keyhole_core).
resolve_and_verify_active_lib_dir() {
  local active_dir="" expected_uid link_uid rel_real releases_real entry scan_root
  if ! assert_root_owned_safe "$LIB_DST" d; then return 1; fi

  if [[ -L "$LIB_DST/current" ]]; then
    if ! assert_root_owned_safe "$LIB_DST/releases" d; then return 1; fi
    expected_uid="$(_expected_owner_uid)"
    if ! link_uid=$(stat -c '%u' "$LIB_DST/current"); then
      echo "Recovery check failed: cannot stat $LIB_DST/current" >&2
      return 1
    fi
    if [[ ! $link_uid =~ ^[0-9]+$ || $link_uid -ne $expected_uid ]]; then
      echo "Recovery check failed: $LIB_DST/current is not owned by uid $expected_uid" >&2
      return 1
    fi
    if ! rel_real="$(readlink -f "$LIB_DST/current")"; then return 1; fi
    if ! releases_real="$(readlink -f "$LIB_DST/releases")"; then return 1; fi
    if [[ -z $rel_real || "$(dirname "$rel_real")" != "$releases_real" ]]; then
      echo "Recovery check failed: active release escapes $LIB_DST/releases" >&2
      return 1
    fi
    if ! assert_root_owned_safe "$rel_real" d; then return 1; fi
    if ! assert_root_owned_safe "$rel_real/keyhole-elevate" f; then return 1; fi
    active_dir="$rel_real"
  else
    active_dir="$LIB_DST"
  fi

  if ! assert_root_owned_safe "$active_dir/keyhole_core" d; then return 1; fi
  if ! assert_root_owned_safe "$active_dir/keyhole_core/cli.py" f; then return 1; fi

  scan_root="$active_dir/keyhole_core"
  if [[ -L "$LIB_DST/current" ]]; then
    scan_root="$active_dir"
  fi
  if ! while IFS= read -r -d '' entry; do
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
  done < <(find "$scan_root" -mindepth 1 -print0); then
    return 1
  fi

  ACTIVE_LIB_DIR="$active_dir"
  return 0
}

verify_recovery_available() {
  local target_user="${1:-${TARGET_USER:-}}"
  local require_vault_match="${2:-0}"
  local ACTIVE_LIB_DIR="" vault_file=""

  if ! assert_root_owned_safe "$ELEVATE_DST" f; then return 1; fi
  if ! assert_root_owned_safe "$CLI_DST" f; then return 1; fi
  if ! resolve_and_verify_active_lib_dir; then return 1; fi
  if ! assert_root_owned_safe "$ETC_DIR" d; then return 1; fi
  if ! assert_root_owned_safe "$AUTH_PUB_DST" f; then return 1; fi
  if ! assert_root_owned_safe "$SUDOERS_BASE" f; then return 1; fi
  if ! validate_authorized_pub_file "$AUTH_PUB_DST"; then return 1; fi

  # Confirm installed keys actually match the user's current recovery vault (not just syntax!).
  if ! vault_file="$(resolve_user_vault_path "$target_user")"; then
    echo "Recovery check failed: cannot resolve recovery vault path for user '$target_user'" >&2
    return 1
  fi
  if [[ -n $vault_file ]]; then
    if [[ -f $vault_file || $require_vault_match -eq 1 || -f $SUDOERS_STRICT ]]; then
      validate_vault_matches_authorized_pub "$AUTH_PUB_DST" "$vault_file" "$target_user" || return 1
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
  local tmp_link
  tmp_link="$(mktemp -u "$LIB_DST/.current.next.XXXXXX")" || return 1
  ln -s "$target_rel" "$tmp_link" || return 1
  _chown_symlink_root "$tmp_link" || { rm -f "$tmp_link"; return 1; }
  mv -Tf "$tmp_link" "$LIB_DST/current" || { rm -f "$tmp_link"; return 1; }
  fsync_dir_strict "$LIB_DST" || return 1
  return 0
}

_verify_live_post_activation() {
  local target_user="${1:-${TARGET_USER:-}}"
  local require_vault_match="${2:-0}"
  local ACTIVE_LIB_DIR=""

  if [[ -f $AUTH_PUB_DST && -f $SUDOERS_BASE ]]; then
    verify_recovery_available "$target_user" "$require_vault_match" || return 1
    return 0
  fi
  if ! assert_root_owned_safe "$ELEVATE_DST" f; then return 1; fi
  if ! assert_root_owned_safe "$CLI_DST" f; then return 1; fi
  if ! resolve_and_verify_active_lib_dir; then return 1; fi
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
    if ! pending_dir="$(readlink -f "$(dirname "$pending_vault")")"; then return 1; fi
    if ! dst_dir="$(readlink -f "$(dirname "$vault_dst")")"; then return 1; fi
    if [[ $pending_dir != "$dst_dir" ]]; then
      echo "Refusing pending vault outside user's Keyhole data directory ($dst_dir)" >&2
      return 1
    fi
    validate_authorized_pub_file "$pub_src" || return 1
    validate_vault_matches_authorized_pub "$pub_src" "$pending_vault" "$target_user" || return 1
  elif [[ -n $pub_src ]]; then
    validate_authorized_pub_file "$pub_src" || return 1
    if [[ -n $vault_dst && ( -f $vault_dst || $require_vault_match -eq 1 ) ]]; then
      validate_vault_matches_authorized_pub "$pub_src" "$vault_dst" "$target_user" || return 1
    elif [[ $require_vault_match -eq 1 ]]; then
      echo "Refusing key update under Strict Mode without verifiable recovery vault (--user or --vault)." >&2
      return 1
    fi
  elif [[ -f $AUTH_PUB_DST ]]; then
    validate_authorized_pub_file "$AUTH_PUB_DST" || return 1
    if [[ -n $vault_dst && ( -f $vault_dst || $require_vault_match -eq 1 ) ]]; then
      validate_vault_matches_authorized_pub "$AUTH_PUB_DST" "$vault_dst" "$target_user" || return 1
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

  local stage backup new_rel new_rel_name staged_pub=""
  if ! stage="$(mktemp -d "$lib_parent/.keyhole-stage-XXXXXX")"; then return 1; fi
  if ! backup="$(mktemp -d "$lib_parent/.keyhole-backup-XXXXXX")"; then rm -rf "$stage"; return 1; fi
  chmod 0700 "$backup"
  if ! new_rel="$(mktemp -d "$releases_dir/rev-XXXXXX")"; then rm -rf "$stage" "$backup"; return 1; fi
  chmod 0755 "$new_rel"
  new_rel_name="$(basename "$new_rel")"
  _abort_staged() { rm -rf "$stage" "$backup" "$new_rel"; return 1; }

  # 1. Build immutable candidate release inside $LIB_DST/releases/rev-XXXXXX (ZERO live edits).
  if ! _install_file 0755 "$ELEVATE_SRC" "$new_rel/keyhole-elevate"; then _abort_staged; fi
  if ! _install_dir 0755 "$new_rel/keyhole_core"; then _abort_staged; fi
  while IFS= read -r -d '' rel; do
    local src="$CORE_SRC/$rel" dst="$new_rel/keyhole_core/$rel"
    if ! (_install_dir 0755 "$(dirname "$dst")" && _install_file 0644 "$src" "$dst"); then _abort_staged; fi
  done < <(cd "$CORE_SRC" && find . -type f -name '*.py' ! -path '*/__pycache__/*' -print0)
  _chown_tree_root "$new_rel"
  chmod 0755 "$new_rel"

  if ! _write_elevate_dispatcher "$stage/elevate-dispatcher"; then _abort_staged; fi
  if ! _write_cli_dispatcher "$stage/cli-dispatcher"; then _abort_staged; fi
  if [[ -n $pub_src ]]; then
    staged_pub="$stage/authorized.pub.new"
    if ! install_file_durable 0644 "$pub_src" "$staged_pub"; then _abort_staged; fi
    if ! validate_authorized_pub_file "$staged_pub"; then _abort_staged; fi
    if [[ -n $pending_vault ]]; then
      if ! validate_vault_matches_authorized_pub "$staged_pub" "$pending_vault" "$target_user"; then _abort_staged; fi
    elif [[ -n $vault_dst && ( -f $vault_dst || $require_vault_match -eq 1 ) ]]; then
      if ! validate_vault_matches_authorized_pub "$staged_pub" "$vault_dst" "$target_user"; then _abort_staged; fi
    fi
  fi
  if [[ -n $base_rule ]]; then
    printf '%s\n' "$base_rule" > "$stage/sudoers-base"
    chmod 0440 "$stage/sudoers-base"
    if ! visudo -cf "$stage/sudoers-base" >/dev/null; then
      echo "Staged base sudoers rule failed visudo validation; aborting." >&2
      _abort_staged
    fi
  fi

  # 2. Pre-commit compatibility verification + full durability flush BEFORE touching live state.
  if ! verify_stack_handshake "$new_rel/keyhole-elevate" "$new_rel"; then
    echo "Refusing upgrade: staged verifier and recovery client failed compatibility check." >&2
    _abort_staged
  fi
  if ! (fsync_tree_strict "$new_rel" && fsync_dir_strict "$LIB_DST" && fsync_dir_strict "$lib_parent"); then
    echo "Refusing upgrade: failed to durably flush staged release tree before activation." >&2
    _abort_staged
  fi

  # 3. Snapshot prior live state (retained until activation or rollback is verified).
  local had_current=0 prev_current_target="" prev_rel_abs=""
  local had_elevate=0 had_cli=0 had_pub=0 had_sudoers=0 had_strict=0 had_legacy_core=0 had_vault=0
  local need_dispatcher_install=0 strict_suspended=0 vault_promotion_attempted=0 vault_promoted=0 has_union_pub=0

  if [[ -L "$LIB_DST/current" ]]; then
    if ! prev_current_target="$(readlink "$LIB_DST/current")"; then _abort_staged; fi
    if prev_rel_abs="$(readlink -f "$LIB_DST/current" 2>/dev/null)"; then :; else prev_rel_abs=""; fi
    had_current=1
  fi
  if [[ -d "$LIB_DST/keyhole_core" && ! -L "$LIB_DST/keyhole_core" ]]; then
    had_legacy_core=1
  fi
  if [[ -f $ELEVATE_DST && ! -L $ELEVATE_DST ]]; then if ! cp -p "$ELEVATE_DST" "$backup/keyhole-elevate"; then _abort_staged; fi; had_elevate=1; fi
  if [[ -f $CLI_DST && ! -L $CLI_DST ]]; then if ! cp -p "$CLI_DST" "$backup/keyhole"; then _abort_staged; fi; had_cli=1; fi
  if [[ -f $AUTH_PUB_DST && ! -L $AUTH_PUB_DST ]]; then if ! cp -p "$AUTH_PUB_DST" "$backup/authorized.pub"; then _abort_staged; fi; had_pub=1; fi
  if [[ -f $SUDOERS_BASE && ! -L $SUDOERS_BASE ]]; then if ! cp -p "$SUDOERS_BASE" "$backup/sudoers-base"; then _abort_staged; fi; had_sudoers=1; fi
  if [[ -f $SUDOERS_STRICT && ! -L $SUDOERS_STRICT ]]; then if ! cp -p "$SUDOERS_STRICT" "$backup/sudoers-strict"; then _abort_staged; fi; had_strict=1; fi
  if [[ -n $pending_vault && -n $vault_dst ]]; then
    if [[ -L $vault_dst ]]; then echo "Refusing symlink vault destination: $vault_dst" >&2; _abort_staged; fi
    if [[ -f $vault_dst ]]; then if ! backup_user_vault_safely "$vault_dst" "$backup/vault.enc" "$target_user"; then _abort_staged; fi; had_vault=1; fi
  fi

  if [[ -n $staged_pub && $had_pub -eq 1 ]]; then
    if ! build_union_authorized_pub "$backup/authorized.pub" "$staged_pub" "$stage/authorized.pub.union"; then _abort_staged; fi
    has_union_pub=1
  fi
  if ! fsync_tree_strict "$backup"; then
    echo "Refusing upgrade: failed to durably flush backup snapshot before activation." >&2
    _abort_staged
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
        if ! install_file_durable 0644 "$stage/authorized.pub.union" "$AUTH_PUB_DST"; then rollback_ok=0; fi
      fi
      if [[ $had_vault -eq 1 ]]; then
        if ! user_vault_matches_backup "$backup/vault.enc" "$vault_dst" "$target_user"; then
          if ! promote_user_vault_atomically "$backup/vault.enc" "$vault_dst" "$target_user" 1; then rollback_ok=0; fi
        fi
        if [[ $rollback_ok -ne 1 ]] || ! user_vault_matches_backup "$backup/vault.enc" "$vault_dst" "$target_user" ||
           ([[ $had_pub -eq 1 ]] && ! validate_vault_matches_authorized_pub "$backup/authorized.pub" "$vault_dst" "$target_user" 2>/dev/null); then
          vault_matches_prior=0
          rollback_ok=0
        fi
      else
        if ! remove_user_vault_file_safely "$vault_dst" "$target_user"; then
          vault_matches_prior=0
          rollback_ok=0
        fi
      fi
    fi

    if [[ $had_current -eq 1 ]]; then
      if ! _atomic_switch_current "$prev_current_target"; then rollback_ok=0; fi
    elif [[ -L "$LIB_DST/current" ]]; then
      if ! (rm -f "$LIB_DST/current" && fsync_dir_strict "$LIB_DST"); then rollback_ok=0; fi
    fi

    if [[ $need_dispatcher_install -eq 1 ]]; then
      if [[ $had_elevate -eq 1 ]]; then
        if ! install_file_durable 0755 "$backup/keyhole-elevate" "$ELEVATE_DST"; then rollback_ok=0; fi
      else
        if ! rm -f "$ELEVATE_DST"; then rollback_ok=0; fi
      fi
      if [[ $had_cli -eq 1 ]]; then
        if ! install_file_durable 0755 "$backup/keyhole" "$CLI_DST"; then rollback_ok=0; fi
      else
        if ! rm -f "$CLI_DST"; then rollback_ok=0; fi
      fi
    fi

    # Only remove the new key set (narrowing authorized.pub back to $backup/authorized.pub)
    # AFTER verifying the actual on-disk vault matches the prior generation!
    if [[ -n $pub_src && $vault_matches_prior -eq 1 ]]; then
      if [[ $had_pub -eq 1 ]]; then
        if ! install_file_durable 0644 "$backup/authorized.pub" "$AUTH_PUB_DST"; then rollback_ok=0; fi
      else
        if ! rm -f "$AUTH_PUB_DST"; then rollback_ok=0; fi
      fi
    elif [[ -n $pub_src && $vault_matches_prior -ne 1 ]]; then
      echo "On-disk vault generation could not be restored to prior keys; preserving transitional union keys in $AUTH_PUB_DST." >&2
    fi

    if [[ -n $base_rule ]]; then
      if [[ $had_sudoers -eq 1 ]]; then
        if ! install_file_durable 0440 "$backup/sudoers-base" "$SUDOERS_BASE"; then rollback_ok=0; fi
      else
        if ! rm -f "$SUDOERS_BASE"; then rollback_ok=0; fi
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
           ([[ $had_pub -eq 0 || -z $vault_dst || ! -f $vault_dst ]] || validate_vault_matches_authorized_pub "$AUTH_PUB_DST" "$vault_dst" "$target_user") &&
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
  if [[ $commit_ok -eq 1 && -n $staged_pub ]]; then
    if [[ -n $pending_vault ]]; then
      # Phase 5b: DURABLY install transitional union keys (old U new, file + dir fsync barrier)
      # BEFORE attempting to promote vault.enc.pending -> vault.enc.
      if [[ $has_union_pub -eq 1 ]]; then
        if ! install_file_durable 0644 "$stage/authorized.pub.union" "$AUTH_PUB_DST"; then
          commit_ok=0
        fi
      else
        if ! install_file_durable 0644 "$staged_pub" "$AUTH_PUB_DST"; then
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
      # Verify the actual on-disk vault generation matches $staged_pub BEFORE removing old keys!
      if [[ $commit_ok -eq 1 ]]; then
        if ! validate_vault_matches_authorized_pub "$staged_pub" "$vault_dst" "$target_user"; then
          commit_ok=0
        fi
      fi
    fi
    # Phase 5d: durably install final authorized.pub (new keys matching verified on-disk vault.enc).
    if [[ $commit_ok -eq 1 ]]; then
      if ! install_file_durable 0644 "$staged_pub" "$AUTH_PUB_DST"; then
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
  if [[ $vault_promoted -eq 1 && -n $pending_vault ]]; then
    remove_user_vault_file_safely "$pending_vault" "$target_user" || true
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
