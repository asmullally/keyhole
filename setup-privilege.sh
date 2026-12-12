#!/bin/bash
# Keyhole — Privileged setup helper
# Installs /usr/local/bin/keyhole-elevate, /etc/keyhole/authorized.pub,
# and manages Standard vs. Strict sudo mode safely via visudo-validated drop-ins.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ELEVATE_SRC="$REPO_DIR/backend/keyhole-elevate"
CLI_SRC="$REPO_DIR/backend/keyhole"
ELEVATE_DST="/usr/local/bin/keyhole-elevate"
CLI_DST="/usr/local/bin/keyhole"
ETC_DIR="/etc/keyhole"
AUTH_PUB_DST="$ETC_DIR/authorized.pub"
SUDOERS_BASE="/etc/sudoers.d/50-keyhole"
SUDOERS_STRICT="/etc/sudoers.d/99-keyhole-strict"

usage() {
  cat <<'USAGE'
Usage: setup-privilege.sh <command> [options]

Commands:
  install --user <username> --pub <authorized.pub>
      Install keyhole-elevate, authorized public keys, base sudoers rule, and /usr/local/bin/keyhole wrapper.
  update-keys --pub <authorized.pub>
      Update /etc/keyhole/authorized.pub after recording a new root keyhole.
  strict --user <username> --enable | --disable
      Toggle Strict Mode (disables normal password sudo for <username>, keeping
      only keyhole-elevate + offline recovery key).
  uninstall
      Remove keyhole-elevate, sudoers drop-ins, /etc/keyhole, and /usr/local/bin/keyhole.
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

cmd="${1:-}"
shift || true

case "$cmd" in
  install)
    require_root
    TARGET_USER=""
    PUB_SRC=""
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

    # Install a convenient system CLI wrapper for raw-TTY `keyhole recover`
    if [[ -f $CLI_SRC ]]; then
      cat > "$CLI_DST" <<EOF
#!/usr/bin/python3
import sys
sys.path.insert(0, "$REPO_DIR/backend")
from keyhole_core.cli import main
raise SystemExit(main())
EOF
      chmod 0755 "$CLI_DST"
    fi

    if [[ -n $PUB_SRC && -f $PUB_SRC ]]; then
      install -o root -g root -m 0644 "$PUB_SRC" "$AUTH_PUB_DST"
    fi

    BASE_RULE=$(cat <<EOF
# Managed by Keyhole — allow challenge-response verifier only.
Defaults!$ELEVATE_DST env_reset
$TARGET_USER ALL=(root) NOPASSWD: $ELEVATE_DST
EOF
)
    install_sudoers_file "$BASE_RULE" "$SUDOERS_BASE"
    echo "Installed $ELEVATE_DST and $SUDOERS_BASE for user $TARGET_USER."
    ;;

  update-keys)
    require_root
    PUB_SRC=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --pub) PUB_SRC="${2:-}"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
      esac
    done
    [[ -n $PUB_SRC && -f $PUB_SRC ]] || { echo "Valid --pub file required" >&2; exit 1; }
    install -d -o root -g root -m 0755 "$ETC_DIR"
    install -o root -g root -m 0644 "$PUB_SRC" "$AUTH_PUB_DST"
    echo "Updated $AUTH_PUB_DST."
    ;;

  strict)
    require_root
    TARGET_USER=""
    ACTION=""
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
      [[ -f $ELEVATE_DST && -f $AUTH_PUB_DST ]] || {
        echo "Refusing Strict Mode: install keyhole-elevate and record a root keyhole first." >&2
        exit 1
      }
      STRICT_RULE=$(cat <<EOF
# Managed by Keyhole — Strict Mode (disables normal password sudo for $TARGET_USER)
# Recovery: run 'keyhole recover' in any terminal or TTY with your offline Base32 key.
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
    rm -rf "$ETC_DIR"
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
