#!/bin/bash
# Local installer for Keyhole (copies the repo into ~/.config/omarchy/plugins/asmullally.keyhole
# and installs the ~/.local/bin/keyhole CLI wrapper).
# End users installing via `omarchy plugin add <git-url> --enable` don't even need this script!

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_ID=$(jq -r '.id' "$REPO_DIR/manifest.json")
PLUGIN_DST="$HOME/.config/omarchy/plugins/$PLUGIN_ID"
BIN_DIR="$HOME/.local/bin"
CLI_DST="$BIN_DIR/keyhole"

mkdir -p "$HOME/.config/omarchy/plugins" "$BIN_DIR" "$HOME/.local/share/keyhole"
chmod 0700 "$HOME/.local/share/keyhole"

# Copy cleanly without .git or symlinks so omarchy plugin validate passes.
rm -rf "$PLUGIN_DST"
mkdir -p "$PLUGIN_DST"
for item in manifest.json BarWidget.qml Model.js i18n backend examples setup-privilege.sh LICENSE README.md; do
  if [[ -e "$REPO_DIR/$item" ]]; then
    cp -R "$REPO_DIR/$item" "$PLUGIN_DST/$item"
  fi
done
find "$PLUGIN_DST" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
chmod 0755 "$PLUGIN_DST/setup-privilege.sh" "$PLUGIN_DST/backend/keyhole" "$PLUGIN_DST/backend/keyhole-elevate"

cat > "$CLI_DST" <<EOF
#!/usr/bin/python3
import sys
sys.path.insert(0, "$PLUGIN_DST/backend")
from keyhole_core.cli import main
raise SystemExit(main())
EOF
chmod 0755 "$CLI_DST"

echo "Installed CLI: $CLI_DST"
echo "Installed Omarchy plugin: $PLUGIN_DST ($PLUGIN_ID)"
echo ""
echo "Next steps:"
echo "  1. Validate: omarchy plugin validate $PLUGIN_DST"
echo "  2. Place on bar: omarchy bar put $PLUGIN_ID --section right"
