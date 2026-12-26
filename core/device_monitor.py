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
