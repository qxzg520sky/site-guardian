"""进程与服务检查：systemd 服务状态、指定进程存活、TCP 连接数。"""

from typing import Any, Dict, List

from .base import run
from ..models import CheckItem


def _service_active(name: str) -> str:
    rc, out, _ = run(["systemctl", "is-active", name])
    state = out.strip().lower()
    if state in ("active", "running"):
        return "active"
    if rc == 127:  # 无 systemctl，回退 pgrep
        rc2, pgrep_out, _ = run(["pgrep", "-f", name])
        return "active" if rc2 == 0 else "down"
    return "down"


def _process_alive(pattern: str) -> bool:
    rc, _, _ = run(["pgrep", "-f", pattern])
    return rc == 0


def check_processes(system_cfg: Dict[str, Any]) -> List[CheckItem]:
    items: List[CheckItem] = []
    services: List[str] = system_cfg.get("services", [])
    php_patterns: List[str] = system_cfg.get("php_fpm_processes", [])

    detail: Dict[str, str] = {}
    down: List[str] = []

    for svc in services:
        state = _service_active(svc)
        detail[svc] = state
        if state != "active":
            down.append(svc)

    for pat in php_patterns:
        alive = _process_alive(pat)
        detail[pat] = "active" if alive else "down"
        if not alive:
            down.append(pat)

    proc = CheckItem(check="process", detail={"services": detail})
    if down:
        proc.level = "crit"
        proc.message = "未运行的服务/进程：" + ", ".join(down)
        proc.suggestion = "查看对应服务状态与日志；确认是否被 OOM 杀掉或配置错误。"
    else:
        proc.level = "ok"
        proc.message = "配置的服务/进程均在运行"
    if services or php_patterns:
        items.append(proc)

    # 连接数
    rc, out, _ = run(["ss", "-tan", "state", "established"])
    if rc == 0:
        conns = max(0, len([ln for ln in out.splitlines() if ln.strip()]) - 1)
        conn_item = CheckItem(check="connections", detail={"established": conns})
        if conns > 5000:
            conn_item.level = "crit"
            conn_item.message = f"ESTABLISHED 连接 {conns}，数量偏高"
        elif conns > 2000:
            conn_item.level = "warn"
            conn_item.message = f"ESTABLISHED 连接 {conns}"
        else:
            conn_item.level = "ok"
            conn_item.message = f"ESTABLISHED 连接 {conns}"
        items.append(conn_item)

    return items
