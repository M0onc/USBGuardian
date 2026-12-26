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

install -d "$PREFIX/core" "$PREFIX/control" "$PREFIX/config" "$PREFIX/logs" "$PREFIX/data"
install -m 0644 "$ROOT/main.py" "$PREFIX/main.py"
install -m 0644 "$ROOT/core/"*.py "$PREFIX/core/"
install -m 0644 "$ROOT/control/"*.py "$ROOT/control/"*.html "$PREFIX/control/"
install -m 0644 "$ROOT/config/rules.json" "$ROOT/config/settings.yaml" "$ROOT/config/mac_whitelist.txt" "$ROOT/config/control.json" "$PREFIX/config/"
install -d "$UNIT_DIR"
cat > "$UNIT_DIR/usbguardian.service" <<EOF
[Unit]
Description=USBGuardian USB 接入审计
After=local-fs.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 $PREFIX/main.py --watch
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
else
  echo "文件已安装到 $PREFIX"
  echo "当前不是 root 或没有 systemctl，未启动服务。"
fi

python3 - "$PREFIX" <<'PY'
import secrets, sys
sys.path.insert(0, sys.argv[1])
from control.guard import load_record, save_record
from core.passwords import make_record
record = load_record() or {}
if record.get("adminHash"):
    print("root 口令已经设置，保持不变。")
else:
    password = secrets.token_urlsafe(12)
    save_record(make_record(password))
    print("root 管理员口令（只显示这一次）：" + password)
    print("卸载控制端必须输入这组口令。")
PY
