#!/bin/bash
# 在 Linux 上打出可安装的 deb。需要 dpkg-deb。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="1.3.0"
STAGE="$(mktemp -d)"
OUT="${1:-$ROOT/dist/usbguardian_${VERSION}_all.deb}"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/usbguardian/core" "$STAGE/opt/usbguardian/config" "$STAGE/opt/usbguardian/logs" "$STAGE/lib/systemd/system"
install -m 0644 "$ROOT/main.py" "$STAGE/opt/usbguardian/main.py"
install -m 0644 "$ROOT/core/"*.py "$STAGE/opt/usbguardian/core/"
install -m 0644 "$ROOT/config/rules.json" "$ROOT/config/settings.yaml" "$ROOT/config/mac_whitelist.txt" "$STAGE/opt/usbguardian/config/"
cat > "$STAGE/lib/systemd/system/usbguardian.service" <<'EOF'
[Unit]
Description=USBGuardian USB 接入审计
After=local-fs.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/usbguardian/main.py --watch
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
Architecture: all
Depends: python3 (>= 3.8)
Maintainer: M0on <them0on@163.com>
Description: USB 设备接入审计
 安装后以 systemd 服务运行。新设备插入时按规则写日志。
 不抓键盘报文，也不自动卸载 USB 设备。
EOF
cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/bash
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now usbguardian.service || true
fi
EOF
cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/bash
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now usbguardian.service || true
fi
EOF
cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/opt/usbguardian/config/rules.json
/opt/usbguardian/config/settings.yaml
/opt/usbguardian/config/mac_whitelist.txt
EOF
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm"
mkdir -p "$(dirname "$OUT")"
dpkg-deb --root-owner-group -Zgzip --build "$STAGE" "$OUT"
echo "$OUT"
