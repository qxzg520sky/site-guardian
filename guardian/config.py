"""配置加载与默认值。

配置分两份：
- ``config.json``：全局阈值、AI、通知通道、整机服务/日志/备份路径；
- ``sites.json``：要巡检的站点清单。

两份都用 JSON，避免引入 PyYAML 等第三方依赖。仓库内只放 ``*.example.json``，
真实配置不入库（见 ``.gitignore``）。
"""

import json
import os
from typing import Any, Dict, List

DEFAULTS: Dict[str, Any] = {
    "general": {
        "site_name": "生产服务器",
        "report_dir": "reports",
        "http_timeout": 15,
        # 常驻服务内自动巡检间隔（分钟）；0 表示关闭，只在网页上手动触发
        "schedule_minutes": 0,
        "discover": {
            "nginx_dirs": [
                "/www/server/panel/vhost/nginx",
                "/etc/nginx/conf.d",
                "/etc/nginx/sites-enabled",
                "/usr/local/nginx/conf/vhost",
            ],
            "apache_dirs": [
                "/etc/apache2/sites-enabled",
                "/etc/httpd/conf.d",
                "/www/server/panel/vhost/apache",
            ],
            "webroot_dirs": [
                "/www/wwwroot", "/var/www/html", "/srv/www", "/home/wwwroot", "/var/www",
            ],
            "include_dir_fallback": True,
        },
        "request_headers": {"User-Agent": "SiteGuardian/1.0 (+uptime monitor)"},
        "severity": {
            "disk_warn_percent": 80,
            "disk_crit_percent": 90,
            "mem_avail_warn_mb": 300,
            "mem_avail_crit_mb": 120,
            "cert_warn_days": 30,
            "cert_crit_days": 7,
            "http_slow_seconds": 3.0,
            "backup_warn_hours": 48,
            "backup_crit_hours": 168,
        },
    },
    "ai": {
        "enabled": False,
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-chat",
        "api_key": "",
        "max_tokens": 1024,
        "temperature": 0.3,
        "timeout": 30,
    },
    "notify": {
        "cooldown_minutes": 60,
        "email": {"enabled": False},
        "webhook": {"enabled": False},
        "sms": {"enabled": False},
        "file": {"enabled": True},
    },
    "system": {
        "services": [],
        "php_fpm_processes": [],
        "web_error_logs": [],
        "backup_dirs": [],
        "scan_dirs": [],
        "scan_exclude": [],
        # 日志溯源：路径留空时自动探测宝塔 / 发行版常见位置；阈值可按需覆盖
        "logtrail": {
            "enabled": True,
            "ai_include": ["access", "error", "mysql_slow", "mysql_error", "auth", "syslog"],
            "access_logs": [],
            "error_logs": [],
            "mysql_slow_logs": [],
            "mysql_error_logs": [],
            "auth_logs": [],
            "system_logs": [],
            "thresholds": {},
        },
    },
    "web": {
        "enabled": True,
        "username": "admin",
        "password": "change-me",
        "host": "127.0.0.1",
        "port": 8765,
    },
}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """递归合并：override 覆盖 base，缺省键保留默认值。"""
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _read_json(path: str) -> Dict[str, Any]:
    if not path or not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


class Config:
    """全局配置对象，属性式访问。"""

    def __init__(self, data: Dict[str, Any], config_path: str = ""):
        self._data = data
        self.config_path = config_path
        self.base_dir = os.path.dirname(os.path.abspath(config_path)) if config_path else os.getcwd()

    @classmethod
    def load(cls, config_path: str, sites_path: str) -> "Config":
        raw = _deep_merge(DEFAULTS, _read_json(config_path))
        cfg = cls(raw, config_path)
        cfg.sites = cls._load_sites(sites_path)
        return cfg

    @staticmethod
    def _load_sites(sites_path: str) -> List[Dict[str, Any]]:
        data = _read_json(sites_path)
        sites = data.get("sites", [])
        normalized: List[Dict[str, Any]] = []
        for s in sites:
            if not s.get("domain"):
                continue
            s.setdefault("name", s["domain"])
            s.setdefault("scheme", "https")
            s.setdefault("path", "/")
            s.setdefault("expected_status", [200])
            s.setdefault("enabled", True)
            s.setdefault("tags", [])
            normalized.append(s)
        return normalized

    # -- 便捷访问 --
    @property
    def general(self) -> Dict[str, Any]:
        return self._data["general"]

    @property
    def severity(self) -> Dict[str, Any]:
        return self.general.get("severity", {})

    @property
    def ai(self) -> Dict[str, Any]:
        return self._data["ai"]

    @property
    def notify(self) -> Dict[str, Any]:
        return self._data["notify"]

    @property
    def system(self) -> Dict[str, Any]:
        return self._data["system"]

    @property
    def web(self) -> Dict[str, Any]:
        return self._data.get("web", {})

    def report_dir(self) -> str:
        d = self.general.get("report_dir", "reports")
        if not os.path.isabs(d):
            d = os.path.join(self.base_dir, d)
        os.makedirs(d, exist_ok=True)
        return d
