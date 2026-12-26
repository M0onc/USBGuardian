import os
import socket
from datetime import datetime, timezone

from core.config_loader import ROOT, load_config, load_rules
from core.device_monitor import list_devices, observe
from core.rule_engine import evaluate
from core.samples import cases


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _alerts_for(device, rules):
    obs = observe(device)
    alerts = evaluate(obs, rules)
    name = obs["device"]["name"]
    vendor = obs["device"]["vendor_id"]
    for alert in alerts:
        alert["device_id"] = obs["device"]["id"]
        alert["evidence"] = f"{name} {vendor}，字段 {alert['field']}"
        alert["action"] = "audit"
    return obs, alerts


def _policy():
    config = load_config()
    policy = config.get("policy") or {}
    vendors = policy.get("allow_vendors") or []
    return {
        "defaultAction": policy.get("default_action") or "audit",
        "allowVendors": [str(item) for item in vendors],
        "note": "默认只审计。这个程序不会自动卸载 USB，避免把正在使用的键盘卸掉。",
    }


def _rules_public(rules):
    public = []
    for rule in rules:
        public.append(
            {
                "id": rule.get("id") or "",
                "name": rule.get("name") or "",
                "type": rule.get("type") or "",
                "description": rule.get("description") or "",
            }
        )
    return public


def scan_report():
    rules = load_rules()
    devices = []
    alerts = []
    for device in list_devices():
        obs, found = _alerts_for(device, rules)
        devices.append(
            {
                "id": obs["device"]["id"],
                "name": obs["device"]["name"],
                "vendorId": obs["device"]["vendor_id"],
                "productId": obs["device"]["product_id"],
                "keyboard": obs["interface"]["has_keyboard"],
                "storage": obs["interface"]["has_storage"],
                "network": obs["interface"]["has_network"],
            }
        )
        alerts.extend(found)
    return {
        "available": True,
        "host": socket.gethostname(),
        "scannedAt": _now(),
        "devices": devices,
        "alerts": alerts,
        "replay": replay_cases(rules),
        "rules": _rules_public(rules),
        "policy": _policy(),
    }


def replay_cases(rules=None):
    rules = rules or load_rules()
    report = []
    for case in cases():
        _obs, alerts = _alerts_for(case["device"], rules)
        report.append({"id": case["id"], "name": case["name"], "why": case["why"], "alerts": alerts})
    return report


def self_test():
    rules = load_rules()
    found = {case["id"]: case for case in replay_cases(rules)}
    ducky = found["ducky"]["alerts"]
    disk = found["sandisk"]["alerts"]
    nic = found["nic"]["alerts"]
    ducky_ids = {item["rule_id"] for item in ducky}
    nic_ids = {item["rule_id"] for item in nic}
    ok = (
        "R005" in ducky_ids
        and "R001" in ducky_ids
        and any(item["risk_level"] == "高危" for item in ducky)
        and not any(item["risk_level"] == "高危" for item in disk)
        and "R003" in nic_ids
    )
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    return 0 if ok else 1


def watch(interval=2):
    import signal
    import time

    stop = {"value": False}

    def _stop(_signum, _frame):
        stop["value"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    config = load_config()
    log_path = os.path.join(ROOT, config["paths"]["log_file"])
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    _write_event(log_path, "start", {"device": {"id": "host", "name": socket.gethostname(), "vendor_id": ""}}, [])
    seen = set()
    while not stop["value"]:
        rules = load_rules()
        current = set()
        for device in list_devices():
            obs, alerts = _alerts_for(device, rules)
            device_id = obs["device"]["id"]
            current.add(device_id)
            if device_id not in seen:
                _write_event(log_path, "insert", obs, alerts)
        for device_id in seen - current:
            _write_event(log_path, "remove", {"device": {"id": device_id, "name": device_id, "vendor_id": ""}}, [])
        seen = current
        for _ in range(max(1, int(interval * 10))):
            if stop["value"]:
                break
            time.sleep(0.1)
    return 0


def _write_event(log_path, action, obs, alerts):
    import json

    line = {"time": _now(), "action": action, "device": obs.get("device", {}), "alerts": alerts}
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(line, ensure_ascii=False) + "\n")
