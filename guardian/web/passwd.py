"""命令行重置 Web 面板密码（忘记密码时走服务器命令行，无需网页登录）。

用法::

    # 交互式：回车后两次输入新密码
    python3 -m guardian.web.passwd --config config.json

    # 非交互（脚本/自动化用）
    python3 -m guardian.web.passwd --config config.json --new-password 'YourStrong123'

    # 同时改登录账号
    python3 -m guardian.web.passwd --config config.json --username admin --new-password 'YourStrong123'

命令行设置成功后会清除 ``must_change_password`` 标记；配置文件权限收紧到 600。
"""

import argparse
import getpass
import json
import os
import sys
from typing import Any, Dict, List, Optional


def _load(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as exc:
        print(f"读取配置失败: {exc}", file=sys.stderr)
        sys.exit(3)


def _save(path: str, data: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="重置 Site Guardian 面板密码")
    parser.add_argument("--config", default="config.json", help="配置文件路径")
    parser.add_argument("--username", default="", help="新登录账号（不改则沿用现有）")
    parser.add_argument("--new-password", default="", help="新密码；不传则交互式输入")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    data = _load(args.config)
    web = data.setdefault("web", {})
    web.setdefault("username", "admin")

    username = args.username or web.get("username", "admin")

    new_password = args.new_password
    if not new_password:
        first = getpass.getpass("请输入新密码（至少 6 位）: ")
        second = getpass.getpass("再输一次确认: ")
        if first != second:
            print("两次输入不一致，已取消。", file=sys.stderr)
            return 1
        new_password = first

    if len(new_password) < 6:
        print("密码至少 6 位，已取消。", file=sys.stderr)
        return 1

    web["username"] = username
    web["password"] = new_password
    web["must_change_password"] = False
    _save(args.config, data)

    print(f"密码已重置：账号 {username}，配置写入 {args.config}（权限 600）。")
    print("如面板正在运行，执行 sudo systemctl restart site-guardian 让新密码生效。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
