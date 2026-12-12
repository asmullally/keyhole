#!/bin/bash
# Keyhole — Privileged setup helper
# Installs and upgrades root-owned /usr/local/bin/keyhole-elevate, /usr/local/bin/keyhole,
# /usr/local/lib/keyhole/keyhole_core, /etc/keyhole/authorized.pub,
# and manages Standard vs. Strict sudo mode safely via visudo-validated drop-ins.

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
      /usr/local/lib/keyhole), authorized public keys, and base sudoers rule together with
      compatibility verification and automatic rollback on failure.
  update-keys [--pub <authorized.pub>]
      Atomically upgrade keyhole-elevate, recovery CLI/library, and /etc/keyhole/authorized.pub
      together (preserving existing keys if --pub is omitted), verifying live handshake
      compatibility and rolling back automatically on any failure.
  strict --user <username> --enable | --disable
      Toggle Strict Mode (disables normal password sudo for <username>, keeping
      only keyhole-elevate + verified root-owned offline recovery CLI).
  verify-recovery
      Verify all root-owned recovery binaries, libraries, keys, sudoers rules, and live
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

# Every check below explicitly propagates failure via `|| return 1` so it ALWAYS
# fails closed even when invoked inside `if ! ...` or `... || ...` (where Bash disables set -e).
assert_root_owned_safe() {
  local path="$1"
  local kind="$2" # f or d
  local expected_uid=0
  if [[ $(id -u) -ne 0 && -n ${KEYHOLE_EXPECTED_OWNER_UID:-} ]]; then
    expected_uid="$KEYHOLE_EXPECTED_OWNER_UID"
  fi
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
  /usr/bin/python3 -I - "$pub_path" <<'PY' || return 1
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
    ["/usr/bin/python3", "-I", elevate_bin, "--protocol-version"],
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
            "-I",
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

verify_installed_lib_tree() {
  assert_root_owned_safe "$LIB_DST" d || return 1
  assert_root_owned_safe "$LIB_DST/keyhole_core" d || return 1
  assert_root_owned_safe "$LIB_DST/keyhole_core/cli.py" f || return 1

  local entry
  while IFS= read -r -d '' entry; do
    if [[ -L $entry ]]; then
      echo "Recovery check failed: unexpected symlink inside $LIB_DST: $entry" >&2
      return 1
    elif [[ -d $entry ]]; then
      assert_root_owned_safe "$entry" d || return 1
    elif [[ -f $entry ]]; then
      assert_root_owned_safe "$entry" f || return 1
    else
      echo "Recovery check failed: unexpected entry inside $LIB_DST: $entry" >&2
      return 1
    fi
  done < <(find "$LIB_DST" -mindepth 1 -print0) || return 1
  return 0
}

verify_recovery_available() {
  assert_root_owned_safe "$ELEVATE_DST" f || return 1
  assert_root_owned_safe "$CLI_DST" f || return 1
  verify_installed_lib_tree || return 1
  assert_root_owned_safe "$ETC_DIR" d || return 1
  assert_root_owned_safe "$AUTH_PUB_DST" f || return 1
  assert_root_owned_safe "$SUDOERS_BASE" f || return 1

  validate_authorized_pub_file "$AUTH_PUB_DST" || return 1

  # Confirm base sudoers drop-in is valid.
  visudo -cf "$SUDOERS_BASE" >/dev/null || {
    echo "Recovery check failed: $SUDOERS_BASE failed visudo validation" >&2
    return 1
  }

  # Confirm both root-owned executables run cleanly under python3 -I.
  "$CLI_DST" recover --help >/dev/null || {
    echo "Recovery check failed: $CLI_DST recover --help failed" >&2
    return 1
  }
  /usr/bin/python3 -I "$ELEVATE_DST" --help >/dev/null || {
    echo "Recovery check failed: $ELEVATE_DST --help failed" >&2
    return 1
  }

  # Confirm installed verifier and recovery library speak a compatible bound handshake.
  verify_stack_handshake "$ELEVATE_DST" "$LIB_DST" || return 1
  return 0
}

# Stage, verify end-to-end compatibility, back up the existing working recovery stack,
# atomically upgrade verifier + recovery CLI/library + keys (+ optional sudoers) together,
# and automatically roll back on any failure so recovery is never left broken.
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

  local lib_parent
  lib_parent="$(dirname "$LIB_DST")"
  _install_dir 0755 "$lib_parent" || return 1
  _install_dir 0755 "$(dirname "$ELEVATE_DST")" || return 1
  _install_dir 0755 "$(dirname "$CLI_DST")" || return 1
  _install_dir 0755 "$ETC_DIR" || return 1

  local stage backup
  stage="$(mktemp -d "$lib_parent/.keyhole-stage-XXXXXX")" || return 1
  backup="$(mktemp -d "$lib_parent/.keyhole-backup-XXXXXX")" || { rm -rf "$stage"; return 1; }
  chmod 0700 "$backup"

  # 1. Stage candidate verifier, library, recovery CLI, keys, and sudoers WITHOUT touching live paths.
  _install_file 0755 "$ELEVATE_SRC" "$stage/keyhole-elevate" || { rm -rf "$stage" "$backup"; return 1; }

  _install_dir 0755 "$stage/lib/keyhole_core" || { rm -rf "$stage" "$backup"; return 1; }
  while IFS= read -r -d '' rel; do
    local src="$CORE_SRC/$rel"
    local dst="$stage/lib/keyhole_core/$rel"
    _install_dir 0755 "$(dirname "$dst")" || { rm -rf "$stage" "$backup"; return 1; }
    _install_file 0644 "$src" "$dst" || { rm -rf "$stage" "$backup"; return 1; }
  done < <(cd "$CORE_SRC" && find . -type f -name '*.py' ! -path '*/__pycache__/*' -print0)
  _chown_tree_root "$stage/lib"
  chmod 0755 "$stage/lib"

  cat > "$stage/keyhole" <<EOF
#!/usr/bin/python3 -IB
"""Root-owned Keyhole recovery CLI (runs strictly from $LIB_DST)."""

import sys

sys.path.insert(0, "$LIB_DST")

from keyhole_core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF
  chmod 0755 "$stage/keyhole"
  _chown_tree_root "$stage/keyhole"

  if [[ -n $base_rule ]]; then
    printf '%s\n' "$base_rule" > "$stage/sudoers-base"
    chmod 0440 "$stage/sudoers-base"
    visudo -cf "$stage/sudoers-base" >/dev/null || {
      echo "Staged base sudoers rule failed visudo validation; aborting before modifying system." >&2
      rm -rf "$stage" "$backup"
      return 1
    }
  fi

  # 2. Pre-commit compatibility verification: confirm staged verifier + staged library complete
  #    a live end-to-end bound handshake BEFORE touching any live files!
  if ! verify_stack_handshake "$stage/keyhole-elevate" "$stage/lib"; then
    echo "Refusing upgrade: staged verifier and recovery client failed compatibility check." >&2
    rm -rf "$stage" "$backup"
    return 1
  fi

  # 3. Back up the current working installation so rollback preserves recovery on any failure.
  local had_elevate=0 had_cli=0 had_lib=0 had_pub=0 had_sudoers=0
  if [[ -f $ELEVATE_DST && ! -L $ELEVATE_DST ]]; then
    cp -p "$ELEVATE_DST" "$backup/keyhole-elevate" || { rm -rf "$stage" "$backup"; return 1; }
    had_elevate=1
  fi
  if [[ -f $CLI_DST && ! -L $CLI_DST ]]; then
    cp -p "$CLI_DST" "$backup/keyhole" || { rm -rf "$stage" "$backup"; return 1; }
    had_cli=1
  fi
  if [[ -d $LIB_DST && ! -L $LIB_DST ]]; then
    cp -a "$LIB_DST" "$backup/lib" || { rm -rf "$stage" "$backup"; return 1; }
    had_lib=1
  fi
  if [[ -f $AUTH_PUB_DST && ! -L $AUTH_PUB_DST ]]; then
    cp -p "$AUTH_PUB_DST" "$backup/authorized.pub" || { rm -rf "$stage" "$backup"; return 1; }
    had_pub=1
  fi
  if [[ -f $SUDOERS_BASE && ! -L $SUDOERS_BASE ]]; then
    cp -p "$SUDOERS_BASE" "$backup/sudoers-base" || { rm -rf "$stage" "$backup"; return 1; }
    had_sudoers=1
  fi

  _rollback_upgrade() {
    echo "Upgrade verification failed — rolling back to previous working Keyhole stack." >&2
    rm -f "$ELEVATE_DST.new" "$CLI_DST.new" "$AUTH_PUB_DST.new" "$SUDOERS_BASE.new"
    if [[ $had_elevate -eq 1 ]]; then
      _install_file 0755 "$backup/keyhole-elevate" "$ELEVATE_DST.new" && mv -f "$ELEVATE_DST.new" "$ELEVATE_DST" || true
    else
      rm -f "$ELEVATE_DST"
    fi
    if [[ $had_cli -eq 1 ]]; then
      _install_file 0755 "$backup/keyhole" "$CLI_DST.new" && mv -f "$CLI_DST.new" "$CLI_DST" || true
    else
      rm -f "$CLI_DST"
    fi
    if [[ $had_lib -eq 1 ]]; then
      rm -rf "$LIB_DST"
      mv "$backup/lib" "$LIB_DST" || true
      _chown_tree_root "$LIB_DST" || true
    else
      rm -rf "$LIB_DST"
    fi
    if [[ $had_pub -eq 1 ]]; then
      _install_file 0644 "$backup/authorized.pub" "$AUTH_PUB_DST.new" && mv -f "$AUTH_PUB_DST.new" "$AUTH_PUB_DST" || true
    elif [[ -n $pub_src ]]; then
      rm -f "$AUTH_PUB_DST"
    fi
    if [[ -n $base_rule ]]; then
      if [[ $had_sudoers -eq 1 ]]; then
        _install_file 0440 "$backup/sudoers-base" "$SUDOERS_BASE.new" && mv -f "$SUDOERS_BASE.new" "$SUDOERS_BASE" || true
      else
        rm -f "$SUDOERS_BASE"
      fi
    fi
    rm -rf "$stage" "$backup"
  }

  # 4. Coordinated swap of verifier, recovery library/CLI, keys, and optional base sudoers rule.
  local commit_ok=1
  if ! (_install_file 0755 "$stage/keyhole-elevate" "$ELEVATE_DST.new" && mv -f "$ELEVATE_DST.new" "$ELEVATE_DST"); then
    commit_ok=0
  fi
  if [[ $commit_ok -eq 1 ]]; then
    if [[ -e $LIB_DST ]]; then
      mv "$LIB_DST" "$backup/live_lib_old" || commit_ok=0
    fi
    if [[ $commit_ok -eq 1 ]]; then
      mv "$stage/lib" "$LIB_DST" || commit_ok=0
    fi
  fi
  if [[ $commit_ok -eq 1 ]]; then
    if ! (_install_file 0755 "$stage/keyhole" "$CLI_DST.new" && mv -f "$CLI_DST.new" "$CLI_DST"); then
      commit_ok=0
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

  # 5. Post-commit end-to-end verification on the live installed paths (rolls back on failure!).
  if [[ -f $AUTH_PUB_DST && -f $SUDOERS_BASE ]]; then
    if ! verify_recovery_available; then
      _rollback_upgrade
      return 1
    fi
  else
    if ! (
      assert_root_owned_safe "$ELEVATE_DST" f &&
      assert_root_owned_safe "$CLI_DST" f &&
      verify_installed_lib_tree &&
      "$CLI_DST" recover --help >/dev/null &&
      verify_stack_handshake "$ELEVATE_DST" "$LIB_DST"
    ); then
      _rollback_upgrade
      return 1
    fi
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
