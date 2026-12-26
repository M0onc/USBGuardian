"""旧告警模块已改到 core.service。告警是字典，不再是字符串。"""

from core.service import scan_report

__all__ = ["scan_report"]
