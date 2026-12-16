"""邮件通知：标准库 smtplib，支持 SSL（465）与 STARTTLS（587）。"""

import smtplib
from email.header import Header
from email.mime.text import MIMEText
from typing import Any, Dict, List

from .base import BaseNotifier


class EmailNotifier(BaseNotifier):
    name = "email"

    def send(self, title: str, body: str, level: str, report: Dict[str, Any]) -> bool:
        cfg = self.cfg
        host = cfg.get("host", "")
        port = int(cfg.get("port", 465))
        username = cfg.get("username", "")
        password = cfg.get("password", "")
        sender = cfg.get("from", username)
        receivers: List[str] = cfg.get("to", [])
        use_ssl = bool(cfg.get("ssl", True))
        use_tls = bool(cfg.get("tls", False))

        if not host or not receivers:
            return False

        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = Header(title, "utf-8")
        msg["From"] = sender
        msg["To"] = ", ".join(receivers)

        try:
            if use_ssl:
                server = smtplib.SMTP_SSL(host, port, timeout=15)
            else:
                server = smtplib.SMTP(host, port, timeout=15)
                if use_tls:
                    server.starttls()
            if username:
                server.login(username, password)
            server.sendmail(sender, receivers, msg.as_string())
            server.quit()
            return True
        except Exception:  # noqa: BLE001
            return False
