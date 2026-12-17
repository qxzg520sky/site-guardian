"""统一数据结构。

分级约定：
- ``ok``   正常，无需处理；
- ``warn`` 需关注，下次巡检再看；
- ``crit`` 紧急，需要尽快处理并通知。
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

LEVELS = ("ok", "warn", "crit")
# 级别排序，便于取一轮巡检里的最高级别
LEVEL_RANK = {"ok": 0, "warn": 1, "crit": 2}


@dataclass
class CheckItem:
    """单个检查项的结果。"""

    check: str                       # 检查项名，如 http / cert / disk
    level: str = "ok"                # ok / warn / crit
    message: str = ""                # 一句话结论
    detail: Dict[str, Any] = field(default_factory=dict)  # 原始指标
    suggestion: str = ""             # 规则或模型给出的建议

    def bump(self, level: str) -> None:
        if LEVEL_RANK.get(level, 0) > LEVEL_RANK.get(self.level, 0):
            self.level = level

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SiteResult:
    """单个站点的巡检结果。"""

    name: str
    domain: str
    items: List[CheckItem] = field(default_factory=list)
    level: str = "ok"
    summary: str = ""

    def add(self, item: CheckItem) -> None:
        self.items.append(item)
        self.bump(item.level)

    def bump(self, level: str) -> None:
        if LEVEL_RANK.get(level, 0) > LEVEL_RANK.get(self.level, 0):
            self.level = level

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "level": self.level,
            "summary": self.summary,
            "items": [i.to_dict() for i in self.items],
        }


@dataclass
class HostResult:
    """整机层面（系统资源 / 进程 / 数据库 / 备份 / 日志）的结果。"""

    items: List[CheckItem] = field(default_factory=list)
    level: str = "ok"

    def add(self, item: CheckItem) -> None:
        self.items.append(item)
        self.bump(item.level)

    def bump(self, level: str) -> None:
        if LEVEL_RANK.get(level, 0) > LEVEL_RANK.get(self.level, 0):
            self.level = level

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "items": [i.to_dict() for i in self.items],
        }


@dataclass
class Report:
    """一轮巡检的聚合报告。"""

    timestamp: str
    overall_level: str = "ok"
    host: Optional[HostResult] = None
    sites: List[SiteResult] = field(default_factory=list)
    ai_summary: str = ""
    ai_trail: str = ""
    raw_metrics: Dict[str, Any] = field(default_factory=dict)

    def bump_overall(self, level: str) -> None:
        if LEVEL_RANK.get(level, 0) > LEVEL_RANK.get(self.overall_level, 0):
            self.overall_level = level

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "overall_level": self.overall_level,
            "ai_summary": self.ai_summary,
            "ai_trail": self.ai_trail,
            "host": self.host.to_dict() if self.host else None,
            "sites": [s.to_dict() for s in self.sites],
            "raw_metrics": self.raw_metrics,
        }
