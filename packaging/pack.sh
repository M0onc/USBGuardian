#!/bin/bash
# 用 UPX 给 usbguardian 加壳。这是压缩壳，运行时会自己解开。
# 不是虚拟机壳，也不能用来躲过杀毒软件。upx -d 可以还原。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
make -C "$ROOT/c"
mkdir -p "$ROOT/dist"
cp "$ROOT/c/usbguardian" "$ROOT/dist/usbguardian"
if ! command -v upx >/dev/null 2>&1; then
  echo "没有找到 upx。Debian/Ubuntu 可执行：sudo apt install upx-ucl" >&2
  exit 1
fi
upx --best -q "$ROOT/dist/usbguardian"
"$ROOT/dist/usbguardian" self-test
ls -l "$ROOT/c/usbguardian" "$ROOT/dist/usbguardian"
echo "加壳后的程序：$ROOT/dist/usbguardian"
