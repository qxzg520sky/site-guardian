"""TLS 证书到期检查：读取 443 证书 notAfter，计算剩余天数。"""

import ssl
import socket
from datetime import datetime
from typing import Any, Dict, Optional

from ..models import CheckItem


def _days_left(not_after: Optional[str]) -> Optional[float]:
    if not not_after:
        return None
    try:
        # OpenSSL 返回格式：'Dec 31 23:59:59 2027 GMT'
        expire = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        return (expire - datetime.utcnow()).total_seconds() / 86400
    except ValueError:
        return None


def check_cert(site: Dict[str, Any], severity: Dict[str, Any]) -> CheckItem:
    domain = site["domain"]
    item = CheckItem(check="cert")
    if site.get("scheme", "https") != "https":
        item.level = "ok"
        item.message = "非 HTTPS，跳过证书检查"
        return item

    warn_days = int(severity.get("cert_warn_days", 30))
    crit_days = int(severity.get("cert_crit_days", 7))
    context = ssl.create_default_context()

    try:
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        days = _days_left(not_after)
        item.detail = {"not_after": not_after, "days_left": round(days, 1) if days is not None else None}

        if days is None:
            item.level = "warn"
            item.message = "无法解析证书到期时间"
        elif days < 0:
            item.level = "crit"
            item.message = f"证书已过期 {abs(days):.0f} 天"
            item.suggestion = "立即续期证书并更新 Web 服务配置。"
        elif days < crit_days:
            item.level = "crit"
            item.message = f"证书仅剩 {days:.0f} 天到期"
            item.suggestion = "尽快续期，避免到期后浏览器告警。"
        elif days < warn_days:
            item.level = "warn"
            item.message = f"证书 {days:.0f} 天后到期"
            item.suggestion = "安排续期，可开启自动续期。"
        else:
            item.level = "ok"
            item.message = f"证书有效，剩余约 {days:.0f} 天"
    except Exception as exc:  # noqa: BLE001
        item.level = "crit"
        item.message = f"证书读取失败：{exc}"
        item.suggestion = "确认 443 端口开放、证书链完整；若用 CDN 请在 CDN 侧检查。"
    return item
