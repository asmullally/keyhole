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
  install --user <username> [--pub <authorized.pub>]
      Install/upgrade root-owned keyhole-elevate, root-owned recovery CLI (/usr/local/bin/keyhole +
      versioned /usr/local/lib/keyhole/releases/), authorized public keys, and base sudoers rule
      atomically with live compatibility verification and verified rollback on failure.
  update-keys [--pub <authorized.pub>]
      Atomically switch verifier + recovery CLI/library via /usr/local/lib/keyhole/current and
      update /etc/keyhole/authorized.pub (preserving existing keys if --pub is omitted), retaining
      the prior working stack until activation or rollback is verified.
  strict --user <username> --enable | --disable
      Toggle Strict Mode (disables normal password sudo for <username>, keeping
      only keyhole-elevate + verified root-owned offline recovery CLI).
  verify-recovery
      Verify all root-owned recovery binaries, active release tree, keys, sudoers rules, and live
      verifier/client handshake compatibility.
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
  _install_file 0440 "$tmp" "$target" || return 1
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
  done < <(find "$active_dir/keyhole_core" -mindepth 1 -print0) || return 1

  ACTIVE_LIB_DIR="$active_dir"
  return 0
}

verify_recovery_available() {
  assert_root_owned_safe "$ELEVATE_DST" f || return 1
  assert_root_owned_safe "$CLI_DST" f || return 1
  local ACTIVE_LIB_DIR=""
  resolve_and_verify_active_lib_dir || return 1
  assert_root_owned_safe "$ETC_DIR" d || return 1
  assert_root_owned_safe "$AUTH_PUB_DST" f || return 1
  assert_root_owned_safe "$SUDOERS_BASE" f || return 1

  validate_authorized_pub_file "$AUTH_PUB_DST" || return 1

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
  return 0
}

_verify_live_post_activation() {
  if [[ -f $AUTH_PUB_DST && -f $SUDOERS_BASE ]]; then
    verify_recovery_available || return 1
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

# Stage an immutable versioned release, verify live handshake compatibility before switching,
# switch verifier + recovery CLI/library atomically via /usr/local/lib/keyhole/current,
# keep a working recovery path through interruptions, and retain the prior stack + backups
# until EITHER activation OR rollback has been verified.
coordinated_upgrade_stack() {
  local pub_src="${1:-}"
  local base_rule="${2:-}"

  [[ -f $ELEVATE_SRC && ! -L $ELEVATE_SRC ]] || { echo "Missing verifier source: $ELEVATE_SRC" >&2; return 1; }
  [[ -d $CORE_SRC && ! -L $CORE_SRC ]] || { echo "Missing core library source: $CORE_SRC" >&2; return 1; }

  if [[ -n $pub_src ]]; then
    validate_authorized_pub_file "$pub_src" || return 1
  elif [[ -f $AUTH_PUB_DST ]]; then
    validate_authorized_pub_file "$AUTH_PUB_DST" || return 1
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

  # 3. Snapshot prior live state (prior release + backup retained until activation or rollback is verified).
  local had_current=0 prev_current_target="" prev_rel_abs=""
  local had_elevate=0 had_cli=0 had_pub=0 had_sudoers=0 had_strict=0 had_legacy_core=0
  local need_dispatcher_install=0 strict_suspended=0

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

  if [[ $had_elevate -ne 1 || $had_cli -ne 1 ]] ||
     ! cmp -s "$ELEVATE_DST" "$stage/elevate-dispatcher" ||
     ! cmp -s "$CLI_DST" "$stage/cli-dispatcher"; then
    need_dispatcher_install=1
  fi

  # Verified rollback: checks EVERY restore step (never ignores failures) and retains $backup +
  # prior release on disk unless rollback completes cleanly AND passes verification.
  _rollback_upgrade() {
    echo "Upgrade failed — attempting verified rollback to previous Keyhole stack." >&2
    rm -f "$ELEVATE_DST.new" "$CLI_DST.new" "$AUTH_PUB_DST.new" "$SUDOERS_BASE.new" "$SUDOERS_STRICT.new"
    local rollback_ok=1

    if [[ $had_current -eq 1 ]]; then
      _atomic_switch_current "$prev_current_target" || rollback_ok=0
    elif [[ -L "$LIB_DST/current" ]]; then
      rm -f "$LIB_DST/current" || rollback_ok=0
    fi

    if [[ $need_dispatcher_install -eq 1 ]]; then
      if [[ $had_elevate -eq 1 ]]; then
        (_install_file 0755 "$backup/keyhole-elevate" "$ELEVATE_DST.new" && mv -f "$ELEVATE_DST.new" "$ELEVATE_DST") || rollback_ok=0
      else
        rm -f "$ELEVATE_DST" || rollback_ok=0
      fi
      if [[ $had_cli -eq 1 ]]; then
        (_install_file 0755 "$backup/keyhole" "$CLI_DST.new" && mv -f "$CLI_DST.new" "$CLI_DST") || rollback_ok=0
      else
        rm -f "$CLI_DST" || rollback_ok=0
      fi
    fi

    if [[ -n $pub_src ]]; then
      if [[ $had_pub -eq 1 ]]; then
        (_install_file 0644 "$backup/authorized.pub" "$AUTH_PUB_DST.new" && mv -f "$AUTH_PUB_DST.new" "$AUTH_PUB_DST") || rollback_ok=0
      else
        rm -f "$AUTH_PUB_DST" || rollback_ok=0
      fi
    fi

    if [[ -n $base_rule ]]; then
      if [[ $had_sudoers -eq 1 ]]; then
        (_install_file 0440 "$backup/sudoers-base" "$SUDOERS_BASE.new" && mv -f "$SUDOERS_BASE.new" "$SUDOERS_BASE") || rollback_ok=0
      else
        rm -f "$SUDOERS_BASE" || rollback_ok=0
      fi
    fi

    # Verify rollback integrity BEFORE touching backups or re-enabling Strict Mode.
    local rollback_verified=0
    if [[ $rollback_ok -eq 1 ]]; then
      if [[ $had_elevate -eq 0 && $had_cli -eq 0 ]]; then
        rollback_verified=1
      elif [[ $had_current -eq 1 ]]; then
        if _verify_live_post_activation; then
          rollback_verified=1
        fi
      elif [[ $had_elevate -eq 1 && $had_cli -eq 1 ]]; then
        # Legacy pre-release stack restored: verify files, keys, and sudoers are intact.
        if assert_root_owned_safe "$ELEVATE_DST" f &&
           assert_root_owned_safe "$CLI_DST" f &&
           ([[ $had_pub -eq 0 ]] || validate_authorized_pub_file "$AUTH_PUB_DST") &&
           ([[ $had_sudoers -eq 0 ]] || visudo -cf "$SUDOERS_BASE" >/dev/null); then
          rollback_verified=1
        fi
      fi
    fi

    if [[ $rollback_verified -eq 1 ]]; then
      if [[ $strict_suspended -eq 1 && $had_strict -eq 1 ]]; then
        if visudo -cf "$backup/sudoers-strict" >/dev/null &&
           _install_file 0440 "$backup/sudoers-strict" "$SUDOERS_STRICT.new" &&
           mv -f "$SUDOERS_STRICT.new" "$SUDOERS_STRICT"; then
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
      echo "Rollback could not be verified — retaining backup at $backup and prior release for manual recovery." >&2
      if [[ $strict_suspended -eq 1 ]]; then
        echo "Strict Mode remains temporarily disabled so normal sudo is available." >&2
      fi
      rm -rf "$stage"
    fi
    return 1
  }

  # 4. If Strict Mode is active during a one-time legacy dispatcher install, suspend Strict Mode
  #    across the non-atomic legacy switch so an interruption (SIGKILL/power loss) still leaves
  #    working normal sudo. Once dispatchers are installed, all subsequent switches are a single
  #    atomic rename() of $LIB_DST/current.
  if [[ $had_strict -eq 1 && $need_dispatcher_install -eq 1 ]]; then
    if ! rm -f "$SUDOERS_STRICT"; then
      echo "Failed to safely suspend Strict Mode before legacy migration; aborting untouched." >&2
      rm -rf "$stage" "$backup" "$new_rel"
      return 1
    fi
    strict_suspended=1
  fi

  # 5. Live activation: single atomic symlink switch on $LIB_DST/current (+ dispatchers/keys/sudoers).
  local commit_ok=1
  if ! _atomic_switch_current "releases/$new_rel_name"; then
    commit_ok=0
  fi
  if [[ $commit_ok -eq 1 && $need_dispatcher_install -eq 1 ]]; then
    if ! (_install_file 0755 "$stage/elevate-dispatcher" "$ELEVATE_DST.new" && mv -f "$ELEVATE_DST.new" "$ELEVATE_DST"); then
      commit_ok=0
    fi
    if [[ $commit_ok -eq 1 ]]; then
      if ! (_install_file 0755 "$stage/cli-dispatcher" "$CLI_DST.new" && mv -f "$CLI_DST.new" "$CLI_DST"); then
        commit_ok=0
      fi
    fi
  fi
  if [[ $commit_ok -eq 1 && -n $pub_src ]]; then
    if ! (_install_file 0644 "$pub_src" "$AUTH_PUB_DST.new" && mv -f "$AUTH_PUB_DST.new" "$AUTH_PUB_DST"); then
      commit_ok=0
    fi
  fi
  if [[ $commit_ok -eq 1 && -n $base_rule ]]; then
    if ! (_install_dir 0755 "$(dirname "$SUDOERS_BASE")" && _install_file 0440 "$stage/sudoers-base" "$SUDOERS_BASE.new" && mv -f "$SUDOERS_BASE.new" "$SUDOERS_BASE"); then
      commit_ok=0
    fi
  fi

  if [[ $commit_ok -ne 1 ]]; then
    _rollback_upgrade
    return 1
  fi

  # 6. Post-activation verification on LIVE paths (rolls back if anything fails).
  if ! _verify_live_post_activation; then
    _rollback_upgrade
    return 1
  fi

  # Re-enable Strict Mode ONLY AFTER live activation has passed end-to-end verification.
  if [[ $strict_suspended -eq 1 && $had_strict -eq 1 ]]; then
    if ! (visudo -cf "$backup/sudoers-strict" >/dev/null &&
          _install_file 0440 "$backup/sudoers-strict" "$SUDOERS_STRICT.new" &&
          mv -f "$SUDOERS_STRICT.new" "$SUDOERS_STRICT"); then
      echo "Upgrade verified, but re-enabling Strict Mode failed; normal sudo remains active and backup retained at $backup." >&2
      rm -rf "$stage"
      return 1
    fi
  fi

  # 7. Only AFTER verified activation (and Strict Mode restoration), prune superseded release & backup.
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
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --user) TARGET_USER="${2:-}"; shift 2 ;;
          --pub) PUB_SRC="${2:-}"; shift 2 ;;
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
      if ! coordinated_upgrade_stack "$PUB_SRC" "$BASE_RULE"; then
        exit 1
      fi
      echo "Installed and verified root-owned $ELEVATE_DST, $CLI_DST, $LIB_DST, and $SUDOERS_BASE for user $TARGET_USER."
      ;;

    update-keys)
      require_root
      local PUB_SRC=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --pub) PUB_SRC="${2:-}"; shift 2 ;;
          *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
      done
      if [[ -n $PUB_SRC ]]; then
        [[ -f $PUB_SRC ]] || { echo "Valid --pub file required: $PUB_SRC" >&2; exit 1; }
      elif [[ ! -f $AUTH_PUB_DST ]]; then
        echo "Valid --pub file required (no existing $AUTH_PUB_DST found)" >&2
        exit 1
      fi
      if ! coordinated_upgrade_stack "$PUB_SRC" ""; then
        exit 1
      fi
      echo "Updated and verified $ELEVATE_DST, $CLI_DST, $LIB_DST, and $AUTH_PUB_DST."
      ;;

    verify-recovery)
      require_root
      if ! verify_recovery_available; then
        exit 1
      fi
      echo "Recovery verification passed."
      ;;

    strict)
      require_root
      local TARGET_USER=""
      local ACTION=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --user) TARGET_USER="${2:-}"; shift 2 ;;
          --enable) ACTION="enable"; shift ;;
          --disable) ACTION="disable"; shift ;;
          *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
      done
      [[ -n $TARGET_USER ]] || { echo "--user is required" >&2; exit 1; }
      validate_username "$TARGET_USER"

      if [[ $ACTION == "enable" ]]; then
        if ! verify_recovery_available; then
          echo "Refusing Strict Mode: root-owned recovery stack failed verification." >&2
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
        echo "Strict Mode DISABLED for $TARGET_USER (normal sudo restored)."
      else
        echo "Specify --enable or --disable" >&2
        exit 1
      fi
      ;;

    uninstall)
      require_root
      rm -f "$SUDOERS_STRICT" "$SUDOERS_BASE" "$ELEVATE_DST" "$CLI_DST"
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
