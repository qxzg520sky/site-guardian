"""Web 错误日志汇总：读取日志尾部，按关键字分级统计并采样最近若干条。"""

from collections import deque
from typing import Any, Deque, Dict, List

from .base import mask
from ..models import CheckItem

SEVERITY_KEYWORDS = {
    "crit": ("emerg", "alert", "critical", "panic", "fatal"),
    "warn": ("error", "err", "warning", "warn"),
}
TAIL_LINES = 500
SAMPLE_LINES = 3


def _tail(path: str, lines: int) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            buf: Deque[str] = deque(f, maxlen=lines)
        return list(buf)
    except OSError:
        return []


def check_web_logs(system_cfg: Dict[str, Any]) -> List[CheckItem]:
    items: List[CheckItem] = []
    log_paths: List[str] = system_cfg.get("web_error_logs", [])

    for path in log_paths:
        item = CheckItem(check="web_log", detail={"path": path})
        if not path:
            continue
        lines = _tail(path, TAIL_LINES)
        if not lines:
            item.level = "warn"
            item.message = "日志不可读或为空：%s" % path
            items.append(item)
            continue

        counts: Dict[str, int] = {"crit": 0, "warn": 0}
        samples: List[str] = []
        for line in lines:
            low = line.lower()
            hit = None
            for level, words in SEVERITY_KEYWORDS.items():
                if any(w in low for w in words):
                    hit = level
                    break
            if hit:
                counts[hit] += 1
                if len(samples) < SAMPLE_LINES:
                    samples.append(mask(line.strip()[:240]))

        item.detail.update({"crit_lines": counts["crit"], "warn_lines": counts["warn"], "samples": samples})
        if counts["crit"] > 0:
            item.level = "crit"
            item.message = f"日志出现 {counts['crit']} 条紧急级别记录"
            item.suggestion = "优先看采样行对应的站点与上游错误，必要时回滚近期改动。"
        elif counts["warn"] > 20:
            item.level = "warn"
            item.message = f"日志尾部有 {counts['warn']} 条错误/警告记录"
            item.suggestion = "归类错误来源，关注是否持续增长。"
        else:
            item.level = "ok"
            item.message = f"日志尾部未见明显异常（错误 {counts['warn']} 条）"
        items.append(item)

    return items
