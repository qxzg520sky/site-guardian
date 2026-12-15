"""备份检查：看各备份目录里最新一份备份的年龄与大小，判断是否过期。"""

import os
import time
from typing import Any, Dict, List, Optional

from ..models import CheckItem


def _latest_file(directory: str) -> Dict[str, Any]:
    latest: Dict[str, Any] = {"path": None, "age_hours": None, "size_mb": None}
    if not os.path.isdir(directory):
        latest["missing"] = True
        return latest
    newest_mtime = 0.0
    newest_path: Optional[str] = None
    for root, _dirs, files in os.walk(directory):
        for name in files:
            fp = os.path.join(root, name)
            try:
                mtime = os.path.getmtime(fp)
            except OSError:
                continue
            if mtime > newest_mtime:
                newest_mtime = mtime
                newest_path = fp
    if newest_path:
        latest["path"] = newest_path
        latest["age_hours"] = round((time.time() - newest_mtime) / 3600, 1)
        try:
            latest["size_mb"] = round(os.path.getsize(newest_path) / 1024**2, 1)
        except OSError:
            pass
    else:
        latest["empty"] = True
    return latest


def check_backups(system_cfg: Dict[str, Any], severity: Dict[str, Any]) -> List[CheckItem]:
    items: List[CheckItem] = []
    dirs: List[str] = system_cfg.get("backup_dirs", [])
    warn_h = float(severity.get("backup_warn_hours", 48))
    crit_h = float(severity.get("backup_crit_hours", 168))

    for directory in dirs:
        info = _latest_file(directory)
        item = CheckItem(check="backup", detail={"dir": directory, **info})

        if info.get("missing"):
            item.level = "crit"
            item.message = f"备份目录不存在：{directory}"
            item.suggestion = "确认备份任务路径与挂载是否正常。"
        elif info.get("empty"):
            item.level = "crit"
            item.message = f"备份目录为空：{directory}"
            item.suggestion = "检查备份任务是否成功产出文件。"
        else:
            age = info["age_hours"]
            if age is None:
                item.level = "warn"
                item.message = f"无法读取备份年龄：{directory}"
            elif age > crit_h:
                item.level = "crit"
                item.message = f"最新备份已 {age:.0f} 小时，超过紧急阈值"
                item.suggestion = "立即确认备份链路；长期无备份风险很高。"
            elif age > warn_h:
                item.level = "warn"
                item.message = f"最新备份 {age:.0f} 小时前，偏旧"
                item.suggestion = "核对备份计划与执行日志。"
            else:
                item.level = "ok"
                item.message = f"最新备份 {age:.0f} 小时前（{info.get('size_mb')} MB）"
        items.append(item)
    return items
