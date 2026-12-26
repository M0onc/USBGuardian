"""本地策略与风险摘要。不再引用未提交的数据库和鉴权模块。"""

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.service import scan_report


def risk_summary():
    report = scan_report()
    live_high = [item for item in report["alerts"] if item["risk_level"] == "高危"]
    return {
        "high_risk": len(live_high),
        "devices_total": len(report["devices"]),
        "default_action": report["policy"]["defaultAction"],
    }
