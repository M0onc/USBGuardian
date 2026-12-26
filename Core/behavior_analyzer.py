"""旧分析器已改到 core.rule_engine。条件按规则库的 conditions 数组匹配。"""

from core.rule_engine import evaluate

__all__ = ["evaluate"]
