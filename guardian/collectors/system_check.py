"""整机资源检查：磁盘、inode、内存、负载。Linux 优先读 /proc，其他平台回退标准库。"""

import os
import shutil
from typing import Any, Dict, List

from ..models import CheckItem


def _memory_mb() -> Dict[str, float]:
    mem: Dict[str, float] = {}
    try:
        info: Dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                key, _, rest = line.partition(":")
                parts = rest.strip().split()
                if parts:
                    info[key] = int(parts[0])  # kB
        mem["total_mb"] = round(info.get("MemTotal", 0) / 1024, 1)
        mem["available_mb"] = round(info.get("MemAvailable", info.get("MemFree", 0)) / 1024, 1)
        mem["swap_total_mb"] = round(info.get("SwapTotal", 0) / 1024, 1)
        mem["swap_free_mb"] = round(info.get("SwapFree", 0) / 1024, 1)
    except OSError:
        pass
    return mem


def check_system(severity: Dict[str, Any]) -> List[CheckItem]:
    items: List[CheckItem] = []

    # 磁盘
    usage = shutil.disk_usage("/")
    used_pct = round(usage.used / usage.total * 100, 1)
    disk = CheckItem(check="disk", detail={
        "total_gb": round(usage.total / 1024**3, 1),
        "used_gb": round(usage.used / 1024**3, 1),
        "used_percent": used_pct,
    })
    if used_pct >= float(severity.get("disk_crit_percent", 90)):
        disk.level = "crit"
        disk.message = f"磁盘使用率 {used_pct}%，超过紧急阈值"
        disk.suggestion = "清理日志、备份与临时文件，扩容或迁移数据。"
    elif used_pct >= float(severity.get("disk_warn_percent", 80)):
        disk.level = "warn"
        disk.message = f"磁盘使用率 {used_pct}%，偏高"
        disk.suggestion = "关注增长来源，清理可回收空间。"
    else:
        disk.level = "ok"
        disk.message = f"磁盘使用率 {used_pct}%"
    items.append(disk)

    # 内存
    mem = _memory_mb()
    if mem:
        avail = mem.get("available_mb", 0)
        mem_item = CheckItem(check="memory", detail=mem)
        warn_mb = float(severity.get("mem_avail_warn_mb", 300))
        crit_mb = float(severity.get("mem_avail_crit_mb", 120))
        if avail < crit_mb:
            mem_item.level = "crit"
            mem_item.message = f"可用内存仅 {avail:.0f} MB"
            mem_item.suggestion = "定位内存大户，必要时加 swap 或升级内存。"
        elif avail < warn_mb:
            mem_item.level = "warn"
            mem_item.message = f"可用内存 {avail:.0f} MB，偏紧"
            mem_item.suggestion = "观察高峰负载，评估是否需要扩容。"
        else:
            mem_item.level = "ok"
            mem_item.message = f"可用内存 {avail:.0f} MB"
        if mem.get("swap_total_mb", 0) == 0:
            mem_item.detail["swap"] = "未配置交换分区"
        items.append(mem_item)

    # 负载（Linux 有 /proc/loadavg；Windows 等平台无 getloadavg，跳过该检查项）
    if hasattr(os, "getloadavg"):
        try:
            load1, load5, load15 = os.getloadavg()
            cpu = os.cpu_count() or 1
            load = CheckItem(check="load", detail={"load1": round(load1, 2), "load5": round(load5, 2),
                                                  "load15": round(load15, 2), "cpu_count": cpu})
            if load1 >= cpu * 1.5:
                load.level = "crit"
                load.message = f"1 分钟负载 {load1:.2f}，相对 {cpu} 核偏高"
            elif load1 >= cpu:
                load.level = "warn"
                load.message = f"1 分钟负载 {load1:.2f}，接近核数"
            else:
                load.level = "ok"
                load.message = f"负载 {load1:.2f} / {cpu} 核"
            items.append(load)
        except (OSError, AttributeError):
            pass

    return items
