"""大模型综述：走 OpenAI 兼容的 chat/completions 接口，失败时回退规则摘要。

支持 DeepSeek、通义、智谱、Moonshot 等兼容接口；本机 Ollama 把
``base_url`` 指到 ``http://127.0.0.1:11434``，``api_key`` 留空即可（留空则不调用）。
"""

import json
import time
import urllib.request
from typing import Any, Dict, List

SYSTEM_PROMPT = (
    "你是一名服务器运维巡检助手。下面是一轮巡检里的异常问题清单（已剔除正常项）。"
    "请用中文给出**极简**综述，严格控制篇幅：\n"
    "1. 先给总体评级（正常 / 需关注 / 紧急）一句话；\n"
    "2. 再按紧急程度列问题，最多 5 条，每条一行：站点/范围 + 现象一句话 + 一句处置建议；\n"
    "3. 不要表格、不要复述原始日志、不要展开细节、不要输出可直接照做的高危命令；\n"
    "4. 证据不足就明说，不要臆造指标。"
)

# 综述喂入的体量上限：只带异常项，不灌整份报告明细
_MAX_FINDINGS = 12
_CUT_MESSAGE = 60
_CUT_SUGGESTION = 40


def _report_brief(report: Dict[str, Any]) -> Dict[str, Any]:
    """把整份报告压成精简异常清单，控制喂给模型的输入 token。"""
    brief: List[Dict[str, str]] = []

    def _walk(result: Dict[str, Any], scope: str) -> None:
        for item in result.get("items", []):
            if item.get("level", "ok") == "ok":
                continue
            brief.append({
                "scope": scope,
                "check": item.get("check", ""),
                "level": item.get("level", ""),
                "message": str(item.get("message", ""))[:_CUT_MESSAGE],
                "suggestion": str(item.get("suggestion", ""))[:_CUT_SUGGESTION],
            })

    host = report.get("host") or {}
    _walk(host, "整机")
    for site in report.get("sites", []):
        _walk(site, site.get("name", site.get("domain", "站点")))
    return {"overall_level": report.get("overall_level", "ok"), "findings": brief[:_MAX_FINDINGS]}


def summarize(report: Dict[str, Any], ai_cfg: Dict[str, Any]) -> str:
    if not ai_cfg.get("enabled"):
        return ""
    key = str(ai_cfg.get("api_key", "")).strip()
    if not key:
        return ""

    base = str(ai_cfg.get("base_url", "")).rstrip("/")
    if not base:
        return ""
    model = str(ai_cfg.get("model", "deepseek-chat"))

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(_report_brief(report), ensure_ascii=False)},
        ],
        "max_tokens": int(ai_cfg.get("max_tokens", 1024)),
        "temperature": float(ai_cfg.get("temperature", 0.3)),
    }
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {key}",
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    timeout = int(ai_cfg.get("timeout", 60))

    # 推理模型首次响应可能偏慢，失败重试一次；仍失败由上层回退规则摘要。
    for attempt in range(2):
        req = urllib.request.Request(base + "/chat/completions", data=data,
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            choices = body.get("choices") or []
            if not choices:
                return ""
            message = choices[0].get("message") or {}
            # 推理模型（如 deepseek-reasoner/flash）可能把内容放在 reasoning_content
            content = message.get("content") or message.get("reasoning_content") or ""
            if content.strip():
                return content.strip()
        except Exception:  # noqa: BLE001
            if attempt == 0:
                time.sleep(2)
    return ""
