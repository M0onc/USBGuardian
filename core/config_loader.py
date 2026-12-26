import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def project_path(rel):
    rel = str(rel).replace("\\", "/").lstrip("/")
    if not rel or rel.startswith("..") or "/../" in f"/{rel}":
        raise ValueError("路径越界")
    root = os.path.realpath(ROOT)
    path = os.path.realpath(os.path.join(root, rel))
    if path != root and not path.startswith(root + os.sep):
        raise ValueError("路径越界")
    return path


def _scalar(text):
    text = text.strip().strip('"').strip("'")
    if text in ("true", "false"):
        return text == "true"
    try:
        return int(text)
    except ValueError:
        return text


def _loose_yaml(text):
    """解析本仓库的配置：顶层字段、一层嵌套，以及字符串列表。"""
    root = {}
    section = None
    list_key = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if line.startswith("- "):
            if section is None or list_key is None:
                raise ValueError("列表没有所属字段")
            section[list_key].append(_scalar(line[2:]))
            continue
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        key, rest = key.strip(), rest.strip()
        if indent == 0:
            section = None
            list_key = None
            if rest == "":
                root[key] = {}
                section = root[key]
            else:
                root[key] = _scalar(rest)
            continue
        if section is None:
            raise ValueError("嵌套字段没有父级")
        if rest == "":
            section[key] = []
            list_key = key
        else:
            list_key = None
            section[key] = _scalar(rest)
    return root


def load_config():
    path = os.path.join(ROOT, "config", "settings.yaml")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    try:
        import yaml
        data = yaml.safe_load(text)
    except Exception:
        data = _loose_yaml(text)
    if not isinstance(data, dict):
        raise ValueError("配置不是对象")
    return data


def load_rules():
    config = load_config()
    with open(project_path(config["paths"]["rule_library"]), "r", encoding="utf-8") as handle:
        data = json.load(handle)
    rules = data.get("rules", [])
    if not isinstance(rules, list):
        raise ValueError("规则库格式不对")
    return rules


def read_lines(rel):
    path = project_path(rel)
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as handle:
        return [line.strip().lower() for line in handle if line.strip() and not line.startswith("#")]
