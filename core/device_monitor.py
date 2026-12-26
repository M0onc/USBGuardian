import os


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def _hex_id(text):
    text = (text or "").strip().lower()
    if not text:
        return ""
    if text.startswith("0x"):
        text = text[2:]
    return "0x" + text.zfill(4)


def _int16(text):
    try:
        return int(text, 16)
    except (TypeError, ValueError):
        return 0


def list_devices(root="/sys/bus/usb/devices"):
    if os.name == "nt":
        return _list_windows()
    return _list_sysfs(root)


def _list_sysfs(root):
    if not os.path.isdir(root):
        return []
    devices = []
    for name in sorted(os.listdir(root)):
        if name.startswith("usb") or ":" in name:
            continue
        path = os.path.join(root, name)
        if not os.path.isdir(path):
            continue
        vendor = _hex_id(_read(os.path.join(path, "idVendor")))
        product = _hex_id(_read(os.path.join(path, "idProduct")))
        if not vendor:
            continue
        interfaces = []
        for child in sorted(os.listdir(path)):
            if not child.startswith(name + ":"):
                continue
            iface = os.path.join(path, child)
            interfaces.append(
                {
                    "class": _int16(_read(os.path.join(iface, "bInterfaceClass"))),
                    "subclass": _int16(_read(os.path.join(iface, "bInterfaceSubClass"))),
                    "protocol": _int16(_read(os.path.join(iface, "bInterfaceProtocol"))),
                }
            )
        device_class = _int16(_read(os.path.join(path, "bDeviceClass")))
        if device_class == 9 and not interfaces:
            continue
        devices.append(
            {
                "id": name,
                "vendor_id": vendor,
                "product_id": product,
                "manufacturer": _read(os.path.join(path, "manufacturer"))[:80],
                "product": _read(os.path.join(path, "product"))[:80],
                "device_class": device_class,
                "interfaces": interfaces,
            }
        )
    return devices


def _list_windows():
    """用 PowerShell 读当前插着的 USB 设备。不抓键盘报文。"""
    import json
    import subprocess

    script = (
        "Get-PnpDevice -PresentOnly | "
        "Where-Object { $_.InstanceId -like 'USB*' -or $_.InstanceId -like 'USBSTOR*' } | "
        "Select-Object InstanceId, FriendlyName, Class | ConvertTo-Json -Compress"
    )
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = (done.stdout or "").strip()
    if not text:
        return []
    try:
        rows = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(rows, dict):
        rows = [rows]
    devices = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        instance = str(row.get("InstanceId") or "")
        name = str(row.get("FriendlyName") or "USB 设备")[:80]
        kind = str(row.get("Class") or "")
        vendor, product = "0x0000", "0x0000"
        upper = instance.upper()
        if "VID_" in upper and "PID_" in upper:
            vendor = _hex_id(upper.split("VID_", 1)[1][:4])
            product = _hex_id(upper.split("PID_", 1)[1][:4])
        interfaces = []
        if kind in ("Keyboard", "HIDClass") or "键盘" in name:
            interfaces.append({"class": 3, "subclass": 1, "protocol": 1})
        if kind in ("DiskDrive", "WPD") or "USBSTOR" in upper:
            interfaces.append({"class": 8, "subclass": 6, "protocol": 80})
        if kind == "Net" or "网卡" in name:
            interfaces.append({"class": 2, "subclass": 6, "protocol": 0})
        devices.append(
            {
                "id": instance[:120],
                "vendor_id": vendor,
                "product_id": product,
                "manufacturer": "",
                "product": name,
                "device_class": interfaces[0]["class"] if interfaces else 0,
                "interfaces": interfaces,
            }
        )
    return devices


def observe(device):
    interfaces = device.get("interfaces") or []
    classes = {item.get("class") for item in interfaces}
    protocols = {item.get("protocol") for item in interfaces}
    has_keyboard = 3 in classes and 1 in protocols
    has_storage = 8 in classes or device.get("device_class") == 8
    has_network = bool(classes & {2, 10, 224}) or device.get("device_class") in (2, 10)
    hid = dict(device.get("hid") or {})
    storage = dict(device.get("storage") or {})
    network = dict(device.get("network") or {})
    return {
        "device": {
            "id": device.get("id") or "",
            "vendor_id": device.get("vendor_id") or "",
            "product_id": device.get("product_id") or "",
            "name": device.get("product") or device.get("manufacturer") or "未命名设备",
            "class": device.get("device_class") or 0,
        },
        "interface": {
            "has_keyboard": has_keyboard,
            "has_storage": has_storage,
            "has_network": has_network,
            "composite_hid_storage": has_keyboard and has_storage,
        },
        "hid": hid,
        "storage": storage,
        "network": network,
    }
