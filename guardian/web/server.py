"""内置 Web 控制台后端。

只用 Python 标准库：``http.server`` 提供路由与 Basic Auth，业务逻辑复用
``guardian.main`` 里的采集、分析与通知，不重复实现巡检。

启动::

    python3 -m guardian.web.server --config config.json --sites sites.json

默认只监听 ``127.0.0.1``；需要外网访问时，前面挂一层反代并加 Basic Auth，
或走 SSH 隧道，不要把含密钥的面板直接裸奔到公网。
"""

import argparse
import base64
import json
import os
import re
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..config import Config
from .. import main as main_mod

# 回显时打码的敏感字段名（小写匹配）
SECRET_KEYS = {"api_key", "password", "secret", "access_key_secret",
               "access_key_id", "token", "access_token"}
MASK = "***"
# 报告文件名白名单，防路径穿越
REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.json$")


def _read_json(path: str) -> Dict[str, Any]:
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _mask_secrets(obj: Any) -> Any:
    """递归把敏感字段替换成掩码，用于回显给前端。"""
    if isinstance(obj, dict):
        return {k: (MASK if k.lower() in SECRET_KEYS else _mask_secrets(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_secrets(v) for v in obj]
    return obj


def _strip_masked(raw: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    """合并配置：前端回传的掩码字段不覆盖，保留 ``raw`` 里的原值。"""
    for key, value in incoming.items():
        if key in raw and isinstance(raw[key], dict) and isinstance(value, dict):
            raw[key] = _strip_masked(raw[key], value)
        elif isinstance(value, str) and value == MASK and key in raw:
            continue  # 掩码占位，保留原值
        else:
            raw[key] = value
    return raw


class WebConsole:
    """控制台业务逻辑与运行状态，Handler 只负责 HTTP 转发。"""

    def __init__(self, config_path: str, sites_path: str):
        self.config_path = config_path
        self.sites_path = sites_path
        self.cfg = Config.load(config_path, sites_path)
        self._lock = threading.Lock()
        self._state: Dict[str, Any] = {
            "running": False,
            "started_at": "",
            "finished_at": "",
            "error": "",
            "last_overview": None,
        }

    # -- 配置 / 站点读写 --

    def load_config_view(self) -> Dict[str, Any]:
        raw = _read_json(self.config_path)
        return _mask_secrets(raw)

    def save_config(self, body: Dict[str, Any]) -> None:
        raw = _read_json(self.config_path)
        merged = _strip_masked(raw, body)
        _write_json(self.config_path, merged)
        # 刷新内存配置，下一轮巡检生效
        self.cfg = Config.load(self.config_path, self.sites_path)

    def load_sites(self) -> Dict[str, Any]:
        return _read_json(self.sites_path)

    def save_sites(self, body: Dict[str, Any]) -> None:
        sites = body.get("sites", [])
        normalized: List[Dict[str, Any]] = []
        for s in sites:
            if not isinstance(s, dict) or not s.get("domain"):
                continue
            s.setdefault("name", s["domain"])
            s.setdefault("scheme", "https")
            s.setdefault("path", "/")
            s.setdefault("expected_status", [200])
            s.setdefault("enabled", True)
            s.setdefault("tags", [])
            normalized.append(s)
        _write_json(self.sites_path, {"sites": normalized})
        self.cfg = Config.load(self.config_path, self.sites_path)

    # -- 巡检任务 --

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def trigger_run(self) -> Tuple[bool, str]:
        with self._lock:
            if self._state["running"]:
                return False, "已有一轮巡检在运行"
            self._state["running"] = True
            self._state["started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._state["finished_at"] = ""
            self._state["error"] = ""
        threading.Thread(target=self._run_job, daemon=True).start()
        return True, "巡检已在后台启动"

    def _run_job(self) -> None:
        try:
            cfg = Config.load(self.config_path, self.sites_path)
            report = main_mod.run(cfg, dry_run=False, no_ai=False, only="")
            main_mod._notify(cfg, report, dry_run=False)
            overview = report.to_dict()
            with self._lock:
                self._state["last_overview"] = overview
                self._state["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self._state["error"] = ""
        except Exception as exc:  # noqa: BLE001 - 顶层兜底，状态带回前端
            with self._lock:
                self._state["error"] = str(exc)
                self._state["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        finally:
            with self._lock:
                self._state["running"] = False

    # -- 历史报告 --

    def _report_dir(self) -> str:
        return self.cfg.report_dir()

    def list_reports(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        d = self._report_dir()
        if not os.path.isdir(d):
            return out
        for name in sorted(os.listdir(d), reverse=True):
            if not REPORT_NAME_RE.match(name) or name == ".state.json":
                continue
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            data = _read_json(path)
            if not data:
                continue
            sites = data.get("sites", [])
            crit = sum(1 for s in sites if s.get("level") == "crit")
            warn = sum(1 for s in sites if s.get("level") == "warn")
            out.append({
                "file": name,
                "timestamp": data.get("timestamp", name),
                "overall_level": data.get("overall_level", "ok"),
                "site_count": len(sites),
                "crit": crit,
                "warn": warn,
            })
        return out

    def read_report(self, name: str) -> Optional[Dict[str, Any]]:
        if not REPORT_NAME_RE.match(name):
            return None
        path = os.path.join(self._report_dir(), name)
        if not os.path.isfile(path):
            return None
        return _read_json(path)

    def latest_overview(self) -> Dict[str, Any]:
        reports = self.list_reports()
        if reports:
            latest = self.read_report(reports[0]["file"])
            if latest:
                return latest
        return self.status().get("last_overview") or {}


class Handler(BaseHTTPRequestHandler):
    console: WebConsole

    # -- 基础工具 --

    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _authorized(self) -> bool:
        web = self.console.cfg.web
        if not web.get("enabled", True):
            return True
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(auth[6:]).decode("utf-8")
            user, _, password = decoded.partition(":")
        except (ValueError, UnicodeDecodeError):
            return False
        return user == web.get("username", "admin") and password == web.get("password", "")

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Site Guardian"')
        self.end_headers()
        return False

    def log_message(self, fmt: str, *args: Any) -> None:  # 静默默认访问日志
        return

    # -- 路由 --

    def do_GET(self) -> None:
        if not self._require_auth():
            return
        path = urllib_parse_path(self.path)
        if path in ("/", "/index.html"):
            self._serve_index()
        elif path == "/api/status":
            self._send_json(self.console.status())
        elif path == "/api/overview":
            self._send_json({"report": self.console.latest_overview(),
                             "status": self.console.status()})
        elif path == "/api/sites":
            self._send_json(self.console.load_sites())
        elif path == "/api/config":
            self._send_json(self.console.load_config_view())
        elif path == "/api/reports":
            self._send_json({"reports": self.console.list_reports()})
        elif path.startswith("/api/reports/"):
            name = path[len("/api/reports/"):]
            report = self.console.read_report(name)
            if report is None:
                self._send_json({"error": "报告不存在"}, 404)
            else:
                self._send_json({"report": report})
        else:
            self._send_json({"error": "未找到接口"}, 404)

    def do_POST(self) -> None:
        if not self._require_auth():
            return
        path = urllib_parse_path(self.path)
        body = self._read_body()
        if path == "/api/run":
            ok, msg = self.console.trigger_run()
            self._send_json({"started": ok, "message": msg}, 200 if ok else 409)
        elif path == "/api/sites":
            try:
                self.console.save_sites(body)
                self._send_json({"ok": True})
            except (OSError, ValueError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/config":
            try:
                self.console.save_config(body)
                self._send_json({"ok": True})
            except (OSError, ValueError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
        else:
            self._send_json({"error": "未找到接口"}, 404)

    def _serve_index(self) -> None:
        static = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "static", "index.html")
        if not os.path.exists(static):
            self._send_html("<h1>index.html 缺失</h1>")
            return
        with open(static, "r", encoding="utf-8") as f:
            self._send_html(f.read())


def urllib_parse_path(url: str) -> str:
    return url.split("?", 1)[0]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Site Guardian Web 控制台")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--sites", default="sites.json")
    args = parser.parse_args(argv)

    console = WebConsole(args.config, args.sites_path)
    web = console.cfg.web
    host = web.get("host", "127.0.0.1")
    port = int(web.get("port", 8765))

    handler = type("BoundHandler", (Handler,), {"console": console})
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Site Guardian 控制台已启动：http://{host}:{port}")
    if host == "127.0.0.1":
        print("仅本机可访问；外网请走反代加密码或 SSH 隧道。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
