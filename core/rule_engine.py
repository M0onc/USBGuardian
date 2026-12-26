from core.config_loader import read_lines


def norm_hex(value):
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not text:
        return ""
    return "0x" + text.zfill(4)


def _num(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def get_field(obs, field):
    current = obs
    for part in str(field).split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _same(left, right):
    if isinstance(left, str) and isinstance(right, str):
        if left.lower().startswith("0x") or right.lower().startswith("0x"):
            return norm_hex(left) == norm_hex(right)
    return left == right


def matches(operator, actual, expected, whitelist_loader=read_lines):
    if actual is None:
        return False
    if operator == ">":
        return _num(actual) is not None and _num(expected) is not None and _num(actual) > _num(expected)
    if operator == "<":
        return _num(actual) is not None and _num(expected) is not None and _num(actual) < _num(expected)
    if operator == "!=":
        return not _same(actual, expected) and not (isinstance(actual, (int, float)) and _num(actual) == _num(expected))
    if operator == "==":
        return _same(actual, expected) or (not isinstance(actual, bool) and _num(actual) is not None and _num(actual) == _num(expected) and not isinstance(expected, bool))
    if operator == "in":
        return any(_same(actual, item) for item in expected or [])
    if operator == "not_in":
        return not any(_same(actual, item) for item in expected or [])
    if operator == "not_in_whitelist":
        allowed = set(whitelist_loader(expected))
        return str(actual).strip().lower() not in allowed
    return False


def rule_applies(rule, obs):
    kind = rule.get("type")
    interface = obs.get("interface") or {}
    if kind == "HID":
        return bool(interface.get("has_keyboard") or (obs.get("hid") or {}))
    if kind == "USB_MSC":
        return bool(interface.get("has_storage") or (obs.get("storage") or {}))
    if kind == "CDC_ECM":
        return bool(interface.get("has_network") or (obs.get("network") or {}).get("mac"))
    if kind == "COMPOSITE":
        return "composite_hid_storage" in interface
    return True


def evaluate(obs, rules):
    alerts = []
    for rule in rules:
        if not rule_applies(rule, obs):
            continue
        for condition in rule.get("conditions") or []:
            field = condition.get("field")
            if not matches(condition.get("operator"), get_field(obs, field), condition.get("value")):
                continue
            alerts.append(
                {
                    "rule_id": rule.get("id") or "",
                    "name": rule.get("name") or "",
                    "risk_level": condition.get("risk_level") or "低危",
                    "field": field or "",
                    "description": rule.get("description") or "",
                }
            )
    rank = {"高危": 0, "中危": 1, "低危": 2}
    alerts.sort(key=lambda item: rank.get(item["risk_level"], 9))
    return alerts
