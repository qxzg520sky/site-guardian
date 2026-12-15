"""规则兜底：在未配置模型或模型调用失败时，按采集结果生成中文综述。"""

from typing import Any, Dict, List

LEVEL_TEXT = {"crit": "紧急", "warn": "需关注", "ok": "正常"}


def _collect_items(result: Dict[str, Any], bucket: Dict[str, List[str]], scope: str) -> None:
    for item in result.get("items", []):
        level = item.get("level", "ok")
        if level == "ok":
            continue
        line = f"[{scope}] {item.get('check')}：{item.get('message', '')}"
        if item.get("suggestion"):
            line += f"；建议：{item['suggestion']}"
        bucket.setdefault(level, []).append(line)


def summarize_by_rules(report: Dict[str, Any]) -> str:
    """把 crit / warn 项整理成分段中文摘要。"""
    bucket: Dict[str, List[str]] = {"crit": [], "warn": []}

    host = report.get("host") or {}
    _collect_items(host, bucket, "整机")

    for site in report.get("sites", []):
        _collect_items(site, bucket, site.get("name", site.get("domain", "站点")))

    overall = report.get("overall_level", "ok")
    lines = [f"本轮总体评级：【{LEVEL_TEXT.get(overall, overall)}】"]

    if bucket["crit"]:
        lines.append("")
        lines.append("紧急项：")
        lines.extend(f"- {x}" for x in bucket["crit"])
    if bucket["warn"]:
        lines.append("")
        lines.append("需关注：")
        lines.extend(f"- {x}" for x in bucket["warn"])
    if not bucket["crit"] and not bucket["warn"]:
        lines.append("")
        lines.append("各站点与整机资源检查均正常，未发现需要处理的异常。")

    return "\n".join(lines)
