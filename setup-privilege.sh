#!/bin/bash
# Keyhole — Privileged setup helper
# Installs root-owned /usr/local/bin/keyhole-elevate, /usr/local/bin/keyhole,
# /usr/local/lib/keyhole/keyhole_core, /etc/keyhole/authorized.pub,
# and manages Standard vs. Strict sudo mode safely via visudo-validated drop-ins.

set -euo pipefail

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
  install --user <username> --pub <authorized.pub>
      Install root-owned keyhole-elevate, root-owned recovery CLI (/usr/local/bin/keyhole +
      /usr/local/lib/keyhole), authorized public keys, and base sudoers rule.
  update-keys --pub <authorized.pub>
      Update /etc/keyhole/authorized.pub after recording a new root keyhole.
  strict --user <username> --enable | --disable
      Toggle Strict Mode (disables normal password sudo for <username>, keeping
      only keyhole-elevate + verified root-owned offline recovery CLI).
  verify-recovery
      Verify all root-owned recovery binaries, libraries, keys, and sudoers rules are intact.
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

install_sudoers_file() {
  local content="$1"
  local target="$2"
  local tmp
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' RETURN
  printf '%s\n' "$content" > "$tmp"
  chmod 0440 "$tmp"
  visudo -cf "$tmp" >/dev/null
  install -o root -g root -m 0440 "$tmp" "$target"
}

install_root_owned_recovery_cli() {
  [[ -d $CORE_SRC ]] || { echo "Missing $CORE_SRC" >&2; exit 1; }

  local stage
  stage="$(mktemp -d /usr/local/lib/.keyhole-stage-XXXXXX)"
  trap 'rm -rf "$stage"' RETURN

  install -d -o root -g root -m 0755 "$stage/keyhole_core"
  while IFS= read -r -d '' rel; do
    local src="$CORE_SRC/$rel"
    local dst="$stage/keyhole_core/$rel"
    install -d -o root -g root -m 0755 "$(dirname "$dst")"
    install -o root -g root -m 0644 "$src" "$dst"
  done < <(cd "$CORE_SRC" && find . -type f -name '*.py' ! -path '*/__pycache__/*' -print0)

  rm -rf "$LIB_DST"
  mv "$stage" "$LIB_DST"
  chown -R root:root "$LIB_DST"
  chmod 0755 "$LIB_DST"

  local cli_tmp
  cli_tmp="$(mktemp)"
  cat > "$cli_tmp" <<'EOF'
#!/usr/bin/python3 -I
"""Root-owned Keyhole recovery CLI (runs strictly from /usr/local/lib/keyhole)."""

import sys

sys.path.insert(0, "/usr/local/lib/keyhole")

from keyhole_core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF
  install -o root -g root -m 0755 "$cli_tmp" "$CLI_DST"
  rm -f "$cli_tmp"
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

verify_recovery_available() {
  assert_root_owned_safe "$ELEVATE_DST" f || return 1
  assert_root_owned_safe "$CLI_DST" f || return 1
  assert_root_owned_safe "$LIB_DST" d || return 1
  assert_root_owned_safe "$LIB_DST/keyhole_core" d || return 1
  assert_root_owned_safe "$LIB_DST/keyhole_core/cli.py" f || return 1

  # Verify every file and directory inside $LIB_DST is root-owned and not group/world-writable.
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

  assert_root_owned_safe "$ETC_DIR" d || return 1
  assert_root_owned_safe "$AUTH_PUB_DST" f || return 1
  assert_root_owned_safe "$SUDOERS_BASE" f || return 1

  # Confirm authorized.pub contains valid 32-byte Ed25519 primary AND recovery keys.
  /usr/bin/python3 -I - "$AUTH_PUB_DST" <<'PY' || return 1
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

  # Confirm base sudoers drop-in is valid.
  visudo -cf "$SUDOERS_BASE" >/dev/null || {
    echo "Recovery check failed: $SUDOERS_BASE failed visudo validation" >&2
    return 1
  }

  # Confirm both root-owned executables actually run cleanly under python3 -I.
  "$CLI_DST" recover --help >/dev/null || {
    echo "Recovery check failed: $CLI_DST recover --help failed" >&2
    return 1
  }
  /usr/bin/python3 -I "$ELEVATE_DST" --help >/dev/null || {
    echo "Recovery check failed: $ELEVATE_DST --help failed" >&2
    return 1
  }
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
      [[ -f $ELEVATE_SRC ]] || { echo "Missing $ELEVATE_SRC" >&2; exit 1; }

      install -d -o root -g root -m 0755 "$ETC_DIR"
      install -o root -g root -m 0755 "$ELEVATE_SRC" "$ELEVATE_DST"
      install_root_owned_recovery_cli

      if [[ -n $PUB_SRC && -f $PUB_SRC ]]; then
        install -o root -g root -m 0644 "$PUB_SRC" "$AUTH_PUB_DST"
      fi

      local BASE_RULE
      BASE_RULE=$(cat <<EOF
# Managed by Keyhole — allow challenge-response verifier only.
Defaults!$ELEVATE_DST env_reset
$TARGET_USER ALL=(root) NOPASSWD: $ELEVATE_DST
EOF
)
      install_sudoers_file "$BASE_RULE" "$SUDOERS_BASE"
      echo "Installed root-owned $ELEVATE_DST, $CLI_DST, $LIB_DST, and $SUDOERS_BASE for user $TARGET_USER."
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
      [[ -n $PUB_SRC && -f $PUB_SRC ]] || { echo "Valid --pub file required" >&2; exit 1; }
      install -d -o root -g root -m 0755 "$ETC_DIR"
      install -o root -g root -m 0644 "$PUB_SRC" "$AUTH_PUB_DST"
      if [[ -d $CORE_SRC ]]; then
        install_root_owned_recovery_cli
      fi
      echo "Updated $AUTH_PUB_DST."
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
