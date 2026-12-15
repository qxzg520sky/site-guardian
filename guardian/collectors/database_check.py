"""数据库/缓存连通性检查：只做 TCP 端口探测，不存密码、不执行 SQL。

在 ``config.json -> system.databases`` 里声明要探测的实例::

    "databases": [
      {"type": "mysql",  "host": "127.0.0.1", "port": 3306},
      {"type": "redis",  "host": "127.0.0.1", "port": 6379}
    ]
"""

import socket
from typing import Any, Dict, List

from ..models import CheckItem


def _probe(host: str, port: int, timeout: int = 5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_databases(system_cfg: Dict[str, Any]) -> List[CheckItem]:
    items: List[CheckItem] = []
    for db in system_cfg.get("databases", []):
        label = f"{db.get('type', 'db')} {db.get('host', '127.0.0.1')}:{db.get('port', 3306)}"
        ok = _probe(db.get("host", "127.0.0.1"), int(db.get("port", 3306)))
        item = CheckItem(check="database", detail={"target": label, "reachable": ok})
        if ok:
            item.level = "ok"
            item.message = f"{label} 端口可连通"
        else:
            item.level = "crit"
            item.message = f"{label} 端口不可连通"
            item.suggestion = "确认数据库进程是否存活、端口与防火墙配置。"
        items.append(item)
    return items
