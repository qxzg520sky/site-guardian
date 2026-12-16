"""通知通道基类与公共 HTTP 工具。"""

import json
import urllib.request
from typing import Any, Dict, Optional


def post_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None,
              timeout: int = 10) -> bool:
    """向 webhook 发 JSON，返回是否成功（HTTP 2xx）。"""
    headers = headers or {}
    headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.getcode() < 300
    except Exception:  # noqa: BLE001
        return False


class BaseNotifier:
    name = "base"

    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg or {}
        self.enabled = bool(self.cfg.get("enabled", False))

    def send(self, title: str, body: str, level: str, report: Dict[str, Any]) -> bool:
        """发送一条通知。成功返回 True。"""
        raise NotImplementedError
