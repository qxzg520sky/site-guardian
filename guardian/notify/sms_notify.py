"""短信通知（预留通道）：仅在紧急级别发送，避免告警成本失控。

短信需要先在云厂商申请签名与模板。内置 ``aliyun`` / ``tencent`` 两种 provider；
生产环境建议用云厂商官方 SDK 补全签名，触发条件、级别判断与去重冷却仍由上层负责。
"""

from typing import Any, Dict, List

from .base import BaseNotifier


class SmsNotifier(BaseNotifier):
    name = "sms"

    def send(self, title: str, body: str, level: str, report: Dict[str, Any]) -> bool:
        if level != "crit":
            return False

        cfg = self.cfg
        phones: List[str] = cfg.get("phones", [])
        if not phones:
            return False

        provider = cfg.get("provider", "aliyun").lower()
        template_vars = {"content": title[:60], **cfg.get("template_vars", {})}

        if provider == "aliyun":
            return self._send_aliyun(cfg, phones, template_vars)
        if provider == "tencent":
            return self._send_tencent(cfg, phones, template_vars)
        return False

    def _send_aliyun(self, cfg: Dict[str, Any], phones: List[str],
                     template_vars: Dict[str, str]) -> bool:
        if not cfg.get("access_key_id") or not cfg.get("access_key_secret"):
            return False
        # 按阿里云 RPC 签名规范补全 ACS3 签名后再 POST，或改用官方 SDK。
        return False

    def _send_tencent(self, cfg: Dict[str, Any], phones: List[str],
                      template_vars: Dict[str, str]) -> bool:
        # 腾讯云 SMS v3 需 TC3-HMAC-SHA256 签名；建议用官方 SDK。
        if not cfg.get("access_key_id") or not cfg.get("access_key_secret"):
            return False
        return False
