"""本地报告落盘：Markdown 正文 + 结构化 JSON，作为其他通道不可用时的兜底。"""

import json
import os
from typing import Any, Dict

from .base import BaseNotifier


class FileNotifier(BaseNotifier):
    name = "file"

    def __init__(self, cfg: Dict[str, Any], report_dir: str):
        super().__init__(cfg)
        self.report_dir = report_dir

    def send(self, title: str, body: str, level: str, report: Dict[str, Any]) -> bool:
        os.makedirs(self.report_dir, exist_ok=True)
        stamp = report.get("timestamp", "report")
        # 每轮巡检独立留档：文件名带完整时间戳（YYYY-MM-DD_HHMMSS），
        # 同一天多轮互不覆盖，历史报告逐条累加。
        name_part = stamp.replace(":", "").replace(" ", "_")
        md_path = os.path.join(self.report_dir, f"{name_part}.md")
        json_path = os.path.join(self.report_dir, f"{name_part}.json")

        header = f"# {title}\n\n生成时间：{stamp}　总体评级：{level}\n\n"
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(header + body + "\n")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return True
