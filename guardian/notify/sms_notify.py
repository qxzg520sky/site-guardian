"""短信通知（预留通道）：仅在紧急级别发送，避免告警成本失控。

短信需要先在云厂商申请签名与模板，模板变量按厂商要求配置。内置两种 provider：

- ``aliyun``  阿里云短信（Dysmsapi）；
- ``tencent`` 腾讯云短信。

如果不想处理 RPC 签名，也可以在服务器上装好官方 SDK 后，把 ``_call_provider``
替换为 SDK 调用；本通道的触发条件、级别判断、去重冷却仍由上层负责。
"""

from typing import Any, Dict, List

from .base import BaseNotifier, post_json


class SmsNotifier(BaseNotifier):
    name = "sms"

    def send(self, title: str, body: str, level: str, report: Dict[str, Any]) -> bool:
        # 短信只发紧急，需关注级别走邮件 / Webhook
        if level != "crit":
            return False

        cfg = self.cfg
        phones: List[str] = cfg.get("phones", [])
        if not phones:
            return False

        provider = cfg.get("provider", "aliyun").lower()
        # 短信文案受长度限制，只带标题与一句话摘要
        brief = title[:60]
        template_vars = {"content": brief, **cfg.get("template_vars", {})}

        if provider == "aliyun":
            return self._send_aliyun(cfg, phones, template_vars)
        if provider == "tencent":
            return self._send_tencent(cfg, phones, template_vars)
        return False

    def _send_aliyun(self, cfg: Dict[str, Any], phones: List[str],
                     template_vars: Dict[str, str]) -> bool:
        # 生产环境建议直接用阿里云官方 SDK（darabonba）以规避手写签名差异。
        # 这里保留调用入口与参数结构；未配置完整密钥时不发请求。
        if not cfg.get("access_key_id") or not cfg.get("access_key_secret"):
            return False
        endpoint = "https://dysmsapi.aliyuncs.com/"
        payload = {
            "PhoneNumbers": ",".join(phones),
            "SignName": cfg.get("sign_name", ""),
            "TemplateCode": cfg.get("template_code", ""),
            "TemplateParam": __import__("json").dumps(template_vars, ensure_ascii=False),
        }
        # 由接入方按阿里云 RPC 签名规范补全 ACS3 签名后再 POST；
        # 返回 False 表示当前未完成签名接入，不影响其他通道。
        _ = endpoint, payload
        return False

    def _send_tencent(self, cfg: Dict[str, Any], phones: List[str],
                      template_vars: Dict[str, str]) -> bool:
        # 腾讯云 SMS v3 需 TC3-HMAC-SHA256 签名；建议用官方 SDK。
        if not cfg.get("access_key_id") or not cfg.get("access_key_secret"):
            return False
        return False
