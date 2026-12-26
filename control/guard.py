"""root 管理员校验。控制端没有这个口令不能卸载。"""

import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.passwords import verify_password


def control_path():
    return os.path.join(ROOT, "config", "control.json")


def load_record():
    with open(control_path(), "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if data.get("adminUser") not in (None, "root"):
        return None
    return data


def save_record(extra):
    path = control_path()
    current = {}
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as handle:
            current = json.load(handle)
    current.update(extra)
    current["adminUser"] = "root"
    current.pop("adminToken", None)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(current, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def unlock_path():
    return os.path.join(ROOT, "data", "uninstall.ok")


def grant_uninstall(password):
    record = load_record()
    if not verify_password(password, record):
        return False
    path = unlock_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(stamp + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return True


def main(argv):
    if "--unlock" not in argv:
        print("用法：sudo python3 control/guard.py --unlock", file=sys.stderr)
        print("从标准输入读入 root 口令，通过后才允许卸载控制端。", file=sys.stderr)
        return 2
    password = sys.stdin.readline().rstrip("\n")
    if grant_uninstall(password):
        print("已允许卸载。现在可以运行 uninstall.sh 或 dpkg -r usbguardian。")
        return 0
    print("root 口令不对。控制端保持锁定。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
