#!/bin/bash
# 装到本机并注册 systemd 服务。默认路径需要 root。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-/opt/usbguardian}"
UNIT_DIR="${UNIT_DIR:-/lib/systemd/system}"

if [[ "$(id -u)" -ne 0 && "$PREFIX" == "/opt/usbguardian" ]]; then
  echo "需要管理员权限：sudo ./install.sh" >&2
  exit 1
fi

make -C "$ROOT/c"
BIN="$ROOT/c/usbguardian"
if [[ -x "$ROOT/dist/usbguardian" && "$ROOT/dist/usbguardian" -nt "$ROOT/c/usbguardian" ]]; then
  BIN="$ROOT/dist/usbguardian"
  echo "安装加壳后的程序：$BIN"
fi
install -d "$PREFIX/config" "$PREFIX/logs" "$PREFIX/data"
install -m 0755 "$BIN" "$PREFIX/usbguardian"
install -m 0644 "$ROOT/config/rules.json" "$ROOT/config/mac_whitelist.txt" "$ROOT/config/control.json" "$ROOT/config/agent.json" "$PREFIX/config/"
install -d "$UNIT_DIR"
cat > "$UNIT_DIR/usbguardian.service" <<EOF
[Unit]
Description=USBGuardian USB 接入审计
After=local-fs.target

[Service]
Type=simple
User=root
Environment=UG_ROOT=$PREFIX
ExecStart=$PREFIX/usbguardian watch
WorkingDirectory=$PREFIX
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
cat > "$UNIT_DIR/usbguardian-control.service" <<EOF
[Unit]
Description=USBGuardian 控制端
After=network.target

[Service]
Type=simple
User=root
Environment=UG_ROOT=$PREFIX
ExecStart=$PREFIX/usbguardian control --listen 0.0.0.0:8787
WorkingDirectory=$PREFIX
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
cat > "$UNIT_DIR/usbguardian-agent.service" <<EOF
[Unit]
Description=USBGuardian 终端
After=network.target

[Service]
Type=simple
User=root
Environment=UG_ROOT=$PREFIX
ExecStart=$PREFIX/usbguardian agent
WorkingDirectory=$PREFIX
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now usbguardian.service
  echo "服务已启动。日志：$PREFIX/logs/detection.log"
  echo "本机监视已启用。控制端：sudo systemctl enable --now usbguardian-control"
  echo "终端：先改 config/agent.json，再 sudo systemctl enable --now usbguardian-agent"
else
  echo "文件已安装到 $PREFIX"
  echo "当前不是 root 或没有 systemctl，未启动服务。"
fi

PASS="$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s\n' "$PASS" | UG_ROOT="$PREFIX" "$PREFIX/usbguardian" set-admin
echo "root 管理员口令（只显示这一次）：$PASS"
echo "卸载控制端必须输入这组口令。"
