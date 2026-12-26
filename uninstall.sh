#!/bin/bash
set -euo pipefail
PREFIX="${PREFIX:-/opt/usbguardian}"
UNIT_DIR="${UNIT_DIR:-/lib/systemd/system}"
if [[ "$(id -u)" -ne 0 && "$PREFIX" == "/opt/usbguardian" ]]; then
  echo "需要管理员权限：sudo ./uninstall.sh" >&2
  exit 1
fi
if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now usbguardian.service || true
fi
rm -f "$UNIT_DIR/usbguardian.service"
rm -rf "$PREFIX"
echo "已删除 $PREFIX"
