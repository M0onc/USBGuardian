#!/bin/bash
# 控制端受 root 口令保护。口令不对就不会删除文件。
set -euo pipefail
PREFIX="${PREFIX:-/opt/usbguardian}"
UNIT_DIR="${UNIT_DIR:-/lib/systemd/system}"
if [[ ! -x "$PREFIX/usbguardian" ]]; then
  echo "没有找到控制端：$PREFIX" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 && "$PREFIX" == "/opt/usbguardian" ]]; then
  echo "需要 root 权限：sudo ./uninstall.sh" >&2
  exit 1
fi
if [[ ! -f "$PREFIX/data/uninstall.ok" ]]; then
  if [[ -z "${USBG_ADMIN_PASSWORD:-}" ]]; then
    printf "root 管理员口令："
    stty -echo || true
    read -r USBG_ADMIN_PASSWORD
    stty echo || true
    printf "\n"
  fi
  printf "%s\n" "$USBG_ADMIN_PASSWORD" | UG_ROOT="$PREFIX" "$PREFIX/usbguardian" guard --unlock
fi
if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now usbguardian.service || true
  systemctl disable --now usbguardian-control.service || true
  systemctl disable --now usbguardian-agent.service || true
fi
rm -f "$UNIT_DIR/usbguardian.service" "$UNIT_DIR/usbguardian-control.service" "$UNIT_DIR/usbguardian-agent.service"
rm -rf "$PREFIX"
echo "控制端已卸载"
