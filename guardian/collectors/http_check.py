"""HTTP 可达性检查：状态码、耗时、重定向、连通错误。"""

from typing import Any, Dict

from .base import http_get, mask
from ..models import CheckItem


def check_http(site: Dict[str, Any], general: Dict[str, Any]) -> CheckItem:
    timeout = int(general.get("http_timeout", 15))
    headers = dict(general.get("request_headers", {}))
    slow = float(general.get("severity", {}).get("http_slow_seconds", 3.0))

    scheme = site.get("scheme", "https")
    base = f"{scheme}://{site['domain']}"
    url = base + site.get("path", "/")
    expected = set(int(x) for x in site.get("expected_status", [200]))

    res = http_get(url, timeout, headers)
    item = CheckItem(check="http", detail=res)

    if res.get("status") == 0:
        item.level = "crit"
        item.message = f"无法连接：{res.get('error', '未知错误')}"
        item.suggestion = "检查站点进程、Web 服务、DNS 与安全组；必要时登录服务器看错误日志。"
        return item

    status = res["status"]
    elapsed = res.get("elapsed", 0)
    detail = f"HTTP {status}，耗时 {elapsed}s"

    if status not in expected:
        item.level = "crit"
        item.message = f"状态码 {status}，不在期望集合 {sorted(expected)} 内"
        item.suggestion = "确认站点是否报错页、维护页或被重定向；结合 Web 日志定位。"
        return item

    if elapsed >= slow:
        item.level = "warn"
        item.message = detail + "，响应偏慢"
        item.suggestion = "检查数据库慢查询、PHP/进程负载、静态资源与缓存命中率。"
        return item

    item.level = "ok"
    item.message = detail
    return item
