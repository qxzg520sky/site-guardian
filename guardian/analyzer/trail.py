"""AI 日志溯源诊断：把多类日志线索交给大模型做关联、根因与处置建议。

和 ``analyzer.ai`` 的整机综述分工不同：综述面向「这轮整体健不健康」，
本模块面向「出问题时，日志从哪来、是什么类型、怎么串起来、怎么处理」。

输入是巡检报告 + 采集器产出的结构化 ``trail`` 线索；模型失败或未配置时，
由规则兜底把关键线索列成清单，保证面板始终有内容。
"""

import json
import time
import urllib.request
from typing import Any, Dict, List, Tuple

# 日志类型清单；matches 类型 -> 所属日志类型（用于按勾选过滤喂给模型的内容）
ALL_KINDS = ["access", "error", "mysql_slow", "mysql_error", "auth", "syslog"]
TYPE_TO_KIND = {
    "http_5xx": "access", "suspicious_scan": "access",
    "upstream_error": "error",
    "slow_query": "mysql_slow", "mysql_error": "mysql_error",
    "brute_force": "auth", "syslog_alert": "syslog",
}
# 喂给模型的体量上限：避免整份日志全量灌进去烧 token
MAX_FINDINGS = 20
MAX_SAMPLES = 2
CUT_EVIDENCE = 160
CUT_SUMMARY = 120

SYSTEM_PROMPT = (
    "你是一名资深服务器运维与安全分析员。下面是一轮巡检的检查项与多类日志溯源线索"
    "（Nginx 访问/错误日志、MySQL 慢查询与错误日志、系统登录日志、系统日志）。"
    "请基于这些证据做溯源分析，严格按下面五段输出 Markdown，使用中文：\n"
    "1. **现象**：发生了什么，涉及哪个站点/服务，时间范围；\n"
    "2. **证据**：引用日志里的状态码、IP、路径、错误信息等原始线索；\n"
    "3. **关联**：把访问日志、错误日志、数据库、登录记录串起来，判断是否同一事件；\n"
    "4. **根因**：最可能的原因，并区分是「攻击扫描/爆破、业务报错、资源不足、"
    "配置或文件缺失、数据库慢查询」中的哪一类；证据不足要明说，不要臆造；\n"
    "5. **建议**：分步骤、可执行的处置动作；不要给出可直接照做的高危删除/绕过命令。\n"
    "若所有线索均正常，直接说明本轮未发现需要溯源的异常。"
)


def _post_chat(base: str, key: str, model: str, messages: List[Dict[str, str]],
               max_tokens: int, temperature: float, timeout: int) -> str:
    payload = {
        "model": model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(base + "/chat/completions", data=data,
                                 headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    choices = body.get("choices") or []
    if not choices:
        return ""
    message = choices[0].get("message") or {}
    # 推理模型可能把内容放在 reasoning_content，content 为空时回退取它
    return (message.get("content") or message.get("reasoning_content") or "").strip()


def _cut(text: Any, limit: int = CUT_EVIDENCE) -> str:
    """截断长文本，避免把整份日志/大 SQL 灌进模型。"""
    s = str(text or "")
    return s if len(s) <= limit else s[:limit] + "…"


def _findings_brief(report: Dict[str, Any]) -> List[Dict[str, str]]:
    """抽取非 ok 的检查项作为背景，限条数、限字数，控制喂给模型的体量。"""
    brief: List[Dict[str, str]] = []

    def _walk(result: Dict[str, Any], scope: str) -> None:
        for item in result.get("items", []):
            if item.get("level", "ok") == "ok":
                continue
            brief.append({
                "scope": scope,
                "check": item.get("check", ""),
                "level": item.get("level", ""),
                "message": _cut(item.get("message", ""), 200),
                "suggestion": _cut(item.get("suggestion", ""), 160),
            })

    host = report.get("host") or {}
    _walk(host, "整机")
    for site in report.get("sites", []):
        _walk(site, site.get("name", site.get("domain", "站点")))
    return brief[:MAX_FINDINGS]


def _trail_brief(trail: Dict[str, Any]) -> Dict[str, Any]:
    """按勾选的日志类型过滤，并对样本/证据裁剪，控制输入体量。"""
    if not trail:
        return {"sources": [], "matches": []}
    include = set(trail.get("ai_include") or ALL_KINDS)

    sources: List[Dict[str, Any]] = []
    for s in trail.get("sources", []):
        if s.get("kind") not in include:
            continue
        samples = [_cut(x, CUT_EVIDENCE) for x in (s.get("samples") or [])[:MAX_SAMPLES]]
        sources.append({"kind": s.get("kind"), "level": s.get("level"),
                        "summary": _cut(s.get("summary"), CUT_SUMMARY), "samples": samples})

    matches: List[Dict[str, Any]] = []
    for m in trail.get("matches", []):
        if TYPE_TO_KIND.get(m.get("type")) not in include:
            continue
        matches.append({"type": m.get("type"), "level": m.get("level"),
                        "evidence": _cut(m.get("evidence"), CUT_EVIDENCE)})
    return {"sources": sources, "matches": matches}


def diagnose(report: Dict[str, Any], ai_cfg: Dict[str, Any],
             trail: Dict[str, Any]) -> str:
    """返回 AI 溯源诊断文本；未配置或调用失败时回退规则摘要。"""
    if not ai_cfg.get("enabled"):
        return rules_fallback(report, trail)
    key = str(ai_cfg.get("api_key", "")).strip()
    base = str(ai_cfg.get("base_url", "")).rstrip("/")
    if not key or not base:
        return rules_fallback(report, trail)

    model = str(ai_cfg.get("model", "deepseek-chat"))
    user_payload = {
        "findings": _findings_brief(report),
        "trail": _trail_brief(trail),
    }
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
    ]

    for attempt in range(2):
        try:
            content = _post_chat(
                base, key, model, messages,
                int(ai_cfg.get("max_tokens", 1024)),
                float(ai_cfg.get("temperature", 0.3)),
                int(ai_cfg.get("timeout", 30)),
            )
            if content.strip():
                return content.strip()
        except Exception:  # noqa: BLE001 - 调用失败走规则兜底
            if attempt == 0:
                time.sleep(2)
    return rules_fallback(report, trail)


def rules_fallback(report: Dict[str, Any], trail: Dict[str, Any]) -> str:
    """规则兜底：按线索级别列出溯源要点。"""
    matches = (trail or {}).get("matches", [])
    if not matches:
        findings = _findings_brief(report)
        if not findings:
            return "本轮各站点与整机检查、日志线索均正常，未发现需要溯源的异常。"
        lines = ["## 规则汇总的溯源线索"]
        for f in findings:
            line = f"- [{f['level']}] {f['scope']} {f['check']}：{f['message']}"
            if f.get("suggestion"):
                line += f"（建议：{f['suggestion']}）"
            lines.append(line)
        return "\n".join(lines)

    level_order = {"crit": 0, "warn": 1, "ok": 2}
    matches.sort(key=lambda m: level_order.get(m.get("level", "ok"), 3))
    label = {"crit": "紧急", "warn": "需关注", "ok": "正常"}
    lines = ["## 规则汇总的溯源线索（未配置模型或模型调用失败）", ""]
    for m in matches:
        lines.append(f"- **[{label.get(m.get('level'), '关注')}]** "
                     f"{m.get('type')}：{m.get('evidence')}")
    return "\n".join(lines)
