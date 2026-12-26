#!/bin/bash
# 打出装 C 程序的 deb。需要 dpkg-deb，以及能编译 usbguardian 的 gcc。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="1.0.0"
STAGE="$(mktemp -d)"
OUT="${1:-$ROOT/dist/usbguardian_${VERSION}_amd64.deb}"
trap 'rm -rf "$STAGE"' EXIT

make -C "$ROOT/c"
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/usbguardian/config" "$STAGE/opt/usbguardian/logs" "$STAGE/opt/usbguardian/data" "$STAGE/lib/systemd/system"
install -m 0755 "$ROOT/c/usbguardian" "$STAGE/opt/usbguardian/usbguardian"
install -m 0644 "$ROOT/config/rules.json" "$ROOT/config/mac_whitelist.txt" "$ROOT/config/control.json" "$ROOT/config/agent.json" "$STAGE/opt/usbguardian/config/"
cat > "$STAGE/lib/systemd/system/usbguardian.service" <<'EOF'
[Unit]
Description=USBGuardian USB 接入审计
After=local-fs.target

[Service]
Type=simple
User=root
ExecStart=/opt/usbguardian/usbguardian watch
WorkingDirectory=/opt/usbguardian
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
cat > "$STAGE/DEBIAN/control" <<EOF
Package: usbguardian
Version: $VERSION
Section: admin
Priority: optional
Architecture: amd64
Maintainer: M0on <them0on@163.com>
Description: USB 设备接入审计
 安装后以 systemd 跑 C 程序 usbguardian watch。
 卸载前要先通过 root 口令，见 uninstall.sh。
EOF
cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/bash
set -e
if ! grep -q '"adminHash": "[0-9a-f]' /opt/usbguardian/config/control.json 2>/dev/null; then
  PASS="$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
  printf '%s\n' "$PASS" | UG_ROOT=/opt/usbguardian /opt/usbguardian/usbguardian set-admin
  echo "root 管理员口令（只显示这一次）：$PASS"
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now usbguardian.service || true
fi
EOF
cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/bash
set -e
if [ ! -f /opt/usbguardian/data/uninstall.ok ]; then
  echo "先执行 uninstall.sh，输入 root 口令后再卸包装。" >&2
  exit 1
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now usbguardian.service || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm"
mkdir -p "$(dirname "$OUT")"
dpkg-deb --root-owner-group -Zgzip --build "$STAGE" "$OUT"
echo "$OUT"
