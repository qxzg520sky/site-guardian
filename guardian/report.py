"""报告渲染与异常项收集。"""

from typing import Any, Dict, List

from .models import LEVELS

LEVEL_TEXT = {"crit": "紧急", "warn": "需关注", "ok": "正常"}


def collect_findings(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """汇总所有非 ok 的检查项，供通知与去重使用。"""
    findings: List[Dict[str, Any]] = []

    def _walk(result: Dict[str, Any], scope: str) -> None:
        for item in result.get("items", []):
            if item.get("level", "ok") == "ok":
                continue
            findings.append({
                "level": item.get("level"),
                "scope": scope,
                "check": item.get("check"),
                "message": item.get("message", ""),
                "suggestion": item.get("suggestion", ""),
            })

    host = report.get("host") or {}
    _walk(host, "整机")
    for site in report.get("sites", []):
        _walk(site, site.get("name", site.get("domain", "站点")))

    findings.sort(key=lambda f: LEVELS.index(f["level"]))
    return findings


def build_title(report: Dict[str, Any], site_name: str) -> str:
    findings = collect_findings(report)
    crit = sum(1 for f in findings if f["level"] == "crit")
    warn = sum(1 for f in findings if f["level"] == "warn")
    level_text = LEVEL_TEXT.get(report.get("overall_level", "ok"), "正常")
    parts = []
    if crit:
        parts.append(f"{crit} 紧急")
    if warn:
        parts.append(f"{warn} 需关注")
    suffix = "，".join(parts) if parts else "全部正常"
    return f"[SiteGuardian][{level_text}] {site_name}巡检：{suffix}"


def build_brief(report: Dict[str, Any], site_name: str, max_items: int = 6) -> str:
    """生成精简通知文案：标题 + 最多 max_items 条一句话异常，供邮件 / Webhook / 短信使用。

    长 Markdown 明细只落本地报告，不塞进短消息通道。
    """
    findings = collect_findings(report)
    _pri = {"crit": 0, "warn": 1, "ok": 2}
    findings.sort(key=lambda f: _pri.get(f["level"], 3))
    lines = [build_title(report, site_name)]
    if not findings:
        lines.append("全部正常，无需处理。")
        return "\n".join(lines)
    for f in findings[:max_items]:
        badge = LEVEL_TEXT.get(f["level"], "关注")
        msg = f["message"][:50]
        lines.append(f"- [{badge}] {f['scope']}：{msg}")
    if len(findings) > max_items:
        lines.append(f"……另有 {len(findings) - max_items} 项，详见面板报告。")
    return "\n".join(lines)


def build_markdown(report: Dict[str, Any]) -> str:
    """生成人类可读的 Markdown 正文（完整明细，落本地报告用）。"""
    lines: List[str] = []

    if report.get("ai_summary"):
        lines.append(report["ai_summary"])
        lines.append("")
    else:
        lines.append("（未配置模型或模型调用失败，以下为规则汇总）")
        lines.append("")

    if report.get("ai_trail"):
        lines.append("## AI 日志溯源")
        lines.append(report["ai_trail"])
        lines.append("")

    host = report.get("host") or {}
    if host.get("items"):
        lines.append("## 整机")
        lines.extend(_render_items(host["items"]))
        lines.append("")

    for site in report.get("sites", []):
        lines.append(f"## {site.get('name', site.get('domain'))}（{site.get('domain')}）")
        lines.extend(_render_items(site.get("items", [])))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_items(items: List[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for item in items:
        badge = LEVEL_TEXT.get(item.get("level", "ok"), "正常")
        line = f"- **{badge}** `{item.get('check')}`：{item.get('message', '')}"
        if item.get("suggestion"):
            line += f"（建议：{item['suggestion']}）"
        out.append(line)
        samples = (item.get("detail") or {}).get("samples") or []
        for sample in samples[:3]:
            out.append(f"  - 日志：{sample}")
    if not out:
        out.append("- 无检查项")
    return out
