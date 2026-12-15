"""告警去重冷却：同一问题在冷却时间内只推送一次。"""

import json
import os
import time
from typing import Dict


class Deduper:
    def __init__(self, state_path: str, cooldown_minutes: int):
        self.state_path = state_path
        self.cooldown = int(cooldown_minutes) * 60
        self._state: Dict[str, float] = self._load()

    def _load(self) -> Dict[str, float]:
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (OSError, ValueError):
                return {}
        return {}

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        with open(self.state_path, "w", encoding="utf-8") as f:
            json.dump(self._state, f, ensure_ascii=False, indent=2)

    def is_cooling(self, key: str) -> bool:
        """该问题是否仍在冷却期内（只读判断，不写状态）。"""
        now = time.time()
        last = self._state.get(key, 0)
        return now - last < self.cooldown

    def mark(self, key: str) -> None:
        """推送成功后记录本次告警时间，进入冷却。"""
        self._state[key] = time.time()
        self._save()

    @staticmethod
    def make_key(level: str, scope: str, check: str, message: str) -> str:
        """用级别 + 作用域 + 检查项 + 结论前若干字做指纹，避免同一告警反复刷。"""
        return f"{level}|{scope}|{check}|{message[:60]}"
