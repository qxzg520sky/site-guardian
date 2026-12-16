"""Webhook 通知：企业微信 / 钉钉 / 飞书 / Server酱 / Bark / Telegram。

在 ``config.json -> notify.webhook`` 里选 ``type`` 并填 ``url``：

- ``wecom``   企业微信群机器人，url 带 ``?key=``；
- ``dingtalk`` 钉钉群机器人，url 带 ``access_token``；
- ``feishu``  飞书群机器人，url 为 hook 地址；
- ``serverchan`` Server酱，url 为 ``https://sctapi.ftqq.com/<SENDKEY>.send``；
- ``bark``    Bark，url 为 ``https://api.day.app/<KEY>``；
- ``telegram`` Telegram 机器人，url 为 ``https://api.telegram.org/bot<TOKEN>``，
  另填 ``chat_id``。
"""

import urllib.parse
from typing import Any, Dict

from .base import BaseNotifier, post_json


class WebhookNotifier(BaseNotifier):
    name = "webhook"

    def send(self, title: str, body: str, level: str, report: Dict[str, Any]) -> bool:
        cfg = self.cfg
        wh_type = cfg.get("type", "wecom").lower()
        url = cfg.get("url", "")
        if not url:
            return False
        text = f"{title}\n\n{body}"
        timeout = int(cfg.get("timeout", 10))

        if wh_type == "wecom":
            return post_json(url, {"msgtype": "text", "text": {"content": text}}, timeout=timeout)
        if wh_type == "dingtalk":
            return post_json(url, {"msgtype": "text", "text": {"content": text}}, timeout=timeout)
        if wh_type == "feishu":
            return post_json(url, {"msg_type": "text", "content": {"text": text}}, timeout=timeout)
        if wh_type == "telegram":
            return post_json(url, {"chat_id": cfg.get("chat_id", ""), "text": text},
                             timeout=timeout)
        if wh_type == "serverchan":
            form = urllib.parse.urlencode({"title": title, "desp": body}).encode("utf-8")
            req_url = url
            return self._post_form(req_url, form, timeout)
        if wh_type == "bark":
            path = "/".join(urllib.parse.quote(x) for x in (title, body[:500]))
            bark_url = url.rstrip("/") + "/" + path
            return self._get(bark_url, timeout)
        return False

    @staticmethod
    def _post_form(url: str, form: bytes, timeout: int) -> bool:
        import urllib.request
        req = urllib.request.Request(url, data=form, headers={
            "Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return 200 <= resp.getcode() < 300
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _get(url: str, timeout: int) -> bool:
        import urllib.request
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                return 200 <= resp.getcode() < 300
        except Exception:  # noqa: BLE001
            return False
