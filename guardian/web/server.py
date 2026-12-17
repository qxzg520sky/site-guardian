"""内置 Web 控制台后端。

只用 Python 标准库：``http.server`` 提供路由与会话登录，业务逻辑复用
``guardian.main`` 里的采集、分析与通知，不重复实现巡检。

鉴权方式：网页表单登录后下发 ``HttpOnly`` 会话 Cookie，不再使用浏览器
原生 Basic Auth 弹窗。首次使用默认账号密码登录后，强制改密。

启动::

    python3 -m guardian.web.server --config config.json --sites sites.json

默认只监听 ``127.0.0.1``；需要外网访问时，前面挂一层反代，
或走 SSH 隧道，不要把含密钥的面板直接裸奔到公网。
"""

import argparse
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime
from http.cookies import SimpleCookie, CookieError
from typing import Any, Dict, List, Optional, Tuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..config import Config
from .. import main as main_mod
from .. import discovery

# 回显时打码的敏感字段名（小写匹配）
SECRET_KEYS = {"api_key", "password", "secret", "access_key_secret",
               "access_key_id", "token", "access_token"}
MASK = "***"
# 报告文件名白名单，防路径穿越
REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.json$")
# 会话有效期：12 小时
SESSION_TTL = 12 * 3600
COOKIE_NAME = "sg_session"
# 默认初始密码；等于该值时视为首次登录，强制改密
DEFAULT_PASSWORD = "change-me"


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
    """控制台业务逻辑、运行状态与会话，Handler 只负责 HTTP 转发。"""

    def __init__(self, config_path: str, sites_path: str):
        self.config_path = config_path
        self.sites_path = sites_path
        self.cfg = Config.load(config_path, sites_path)
        self._lock = threading.Lock()
        self._sessions: Dict[str, float] = {}
        self._state: Dict[str, Any] = {
            "running": False,
            "started_at": "",
            "finished_at": "",
            "error": "",
            "last_overview": None,
            "last_finished_ts": 0.0,
            "next_run_at": "",
        }
        self._scheduler = threading.Thread(target=self._scheduler_loop, daemon=True)
        self._scheduler.start()

    # -- 会话 --

    def create_session(self) -> str:
        token = secrets.token_hex(16)
        self._purge_sessions()
        self._sessions[token] = time.time() + SESSION_TTL
        return token

    def _purge_sessions(self) -> None:
        now = time.time()
        for t in list(self._sessions):
            if self._sessions[t] < now:
                self._sessions.pop(t, None)

    def validate_session(self, token: Optional[str]) -> bool:
        if not token:
            return False
        self._purge_sessions()
        return token in self._sessions

    def destroy_session(self, token: Optional[str]) -> None:
        if token:
            self._sessions.pop(token, None)

    # -- 登录 / 改密 --

    def check_login(self, username: str, password: str) -> bool:
        web = self.cfg.web
        return (secrets.compare_digest(username or "", web.get("username", "admin"))
                and secrets.compare_digest(password or "", web.get("password", "")))

    def must_change_password(self) -> bool:
        web = self.cfg.web
        if web.get("must_change_password", False):
            return True
        if web.get("password", "") == DEFAULT_PASSWORD:
            return True
        return False

    def me(self) -> Dict[str, Any]:
        return {
            "username": self.cfg.web.get("username", "admin"),
            "must_change": self.must_change_password(),
        }

    def change_password(self, old: str, new: str, confirm: str) -> Tuple[bool, str]:
        web = self.cfg.web
        if not secrets.compare_digest(old or "", web.get("password", "")):
            return False, "原密码不正确"
        if len(new or "") < 6:
            return False, "新密码至少 6 位"
        if new != confirm:
            return False, "两次输入的新密码不一致"
        if secrets.compare_digest(new or "", web.get("password", "")):
            return False, "新密码不能与原密码相同"
        raw = _read_json(self.config_path)
        raw.setdefault("web", {})
        raw["web"]["password"] = new
        raw["web"]["must_change_password"] = False
        _write_json(self.config_path, raw)
        self.cfg = Config.load(self.config_path, self.sites_path)
        return True, "密码已修改"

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

    @staticmethod
    def _normalize_sites(sites: Any) -> List[Dict[str, Any]]:
        normalized: List[Dict[str, Any]] = []
        for s in sites or []:
            if not isinstance(s, dict) or not s.get("domain"):
                continue
            s.setdefault("name", s["domain"])
            s.setdefault("scheme", "https")
            s.setdefault("path", "/")
            s.setdefault("expected_status", [200])
            s.setdefault("enabled", True)
            s.setdefault("tags", [])
            normalized.append(s)
        return normalized

    def save_sites(self, body: Dict[str, Any]) -> None:
        normalized = self._normalize_sites(body.get("sites", []))
        _write_json(self.sites_path, {"sites": normalized})
        self.cfg = Config.load(self.config_path, self.sites_path)

    def discover_sites(self) -> Dict[str, Any]:
        existing = {s["domain"] for s in self.cfg.sites}
        cfg = self.cfg.general.get("discover", {})
        result = discovery.discover(cfg, existing)
        return {"environment": result["environment"],
                "candidates": result["candidates"],
                "existing": sorted(existing)}

    def import_sites(self, domains: List[str]) -> Dict[str, Any]:
        raw = _read_json(self.sites_path)
        sites = raw.get("sites", [])
        existing = {s.get("domain") for s in sites if isinstance(s, dict)}
        cfg = self.cfg.general.get("discover", {})
        result = discovery.discover(cfg, existing)
        candidates = {c["domain"]: c for c in result["candidates"]}
        added: List[str] = []
        skipped: List[str] = []
        new_roots: List[str] = []
        for d in domains or []:
            d = (d or "").strip().lower()
            if not d:
                continue
            if d in existing or d not in candidates:
                skipped.append(d)
                continue
            c = candidates[d]
            sites.append({
                "name": c["name"],
                "domain": c["domain"],
                "scheme": c["scheme"],
                "path": c["path"],
                "expected_status": list(c["expected_status"]),
                "enabled": c["enabled"],
                "tags": list(c["tags"]),
            })
            existing.add(d)
            added.append(d)
            if c.get("root") and c["root"] not in new_roots:
                new_roots.append(c["root"])
        normalized = self._normalize_sites(sites)
        _write_json(self.sites_path, {"sites": normalized})

        # 新纳入站点的根目录自动加入 WebShell 查杀扫描范围（去重，不覆盖已有）
        if new_roots:
            raw_cfg = _read_json(self.config_path)
            sys_cfg = raw_cfg.setdefault("system", {})
            scan_dirs = sys_cfg.get("scan_dirs", [])
            for root in new_roots:
                if root not in scan_dirs:
                    scan_dirs.append(root)
            sys_cfg["scan_dirs"] = scan_dirs
            _write_json(self.config_path, raw_cfg)

        self.cfg = Config.load(self.config_path, self.sites_path)
        return {"added": added, "skipped": skipped, "scan_dirs": new_roots}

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
                self._state["last_finished_ts"] = time.time()

    def _scheduler_loop(self) -> None:
        """后台定时巡检：按 ``general.schedule_minutes`` 间隔自动触发。

        只在当前空闲时跑，避免与手动巡检重入；配置每次循环重读，改完间隔即时生效。
        间隔为 0（默认）表示关闭自动巡检，仅网页手动触发。
        """
        while True:
            time.sleep(30)
            try:
                cfg = Config.load(self.config_path, self.sites_path)
                mins = int(cfg.general.get("schedule_minutes", 0) or 0)
                if mins <= 0:
                    with self._lock:
                        self._state["next_run_at"] = ""
                    continue
                now = time.time()
                due = False
                with self._lock:
                    if self._state["running"]:
                        continue
                    last = float(self._state.get("last_finished_ts") or 0)
                    next_ts = last + mins * 60 if last else now + mins * 60
                    self._state["next_run_at"] = datetime.fromtimestamp(
                        next_ts).strftime("%Y-%m-%d %H:%M:%S")
                    if now >= next_ts:
                        due = True
                if due:
                    self.trigger_run()
            except Exception:
                continue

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
        # 按报告内时间戳倒序（文件名仅作存取键，避免日期/时间戳命名混排错乱）
        out.sort(key=lambda r: r["timestamp"], reverse=True)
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

    def _send_json(self, payload: Dict[str, Any], status: int = 200,
                   set_cookie: Optional[str] = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _read_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _cookie(self, name: str) -> Optional[str]:
        header = self.headers.get("Cookie", "")
        if not header:
            return None
        try:
            jar = SimpleCookie()
            jar.load(header)
            if name in jar:
                return jar[name].value
        except (CookieError, AttributeError):
            return None
        return None

    def _session_token(self) -> Optional[str]:
        return self._cookie(COOKIE_NAME)

    def _authenticated(self) -> bool:
        if not self.console.cfg.web.get("enabled", True):
            return True
        return self.console.validate_session(self._session_token())

    @staticmethod
    def _is_public(path: str, method: str) -> bool:
        if method == "GET" and path == "/login":
            return True
        if method == "POST" and path == "/api/login":
            return True
        return False

    def _guard(self, path: str, method: str) -> bool:
        """未登录时：页面跳登录页，接口返回 401。返回是否放行。"""
        if self._is_public(path, method) or self._authenticated():
            return True
        if path.startswith("/api/"):
            self._send_json({"error": "unauthorized"}, 401)
        else:
            self._redirect("/login")
        return False

    def log_message(self, fmt: str, *args: Any) -> None:  # 静默默认访问日志
        return

    # -- 路由 --

    def do_GET(self) -> None:
        path = urllib_parse_path(self.path)
        if not self._guard(path, "GET"):
            return
        if path in ("/", "/index.html"):
            self._serve_index()
        elif path == "/login":
            self._serve_login()
        elif path == "/api/me":
            self._send_json(self.console.me())
        elif path == "/api/status":
            self._send_json(self.console.status())
        elif path == "/api/overview":
            self._send_json({"report": self.console.latest_overview(),
                             "status": self.console.status()})
        elif path == "/api/sites":
            self._send_json(self.console.load_sites())
        elif path == "/api/discover":
            self._send_json(self.console.discover_sites())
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
        path = urllib_parse_path(self.path)
        if not self._guard(path, "POST"):
            return
        body = self._read_body()
        if path == "/api/login":
            if self.console.check_login(body.get("username", ""), body.get("password", "")):
                token = self.console.create_session()
                cookie = (f"{COOKIE_NAME}={token}; HttpOnly; Path=/; "
                           f"SameSite=Lax; Max-Age={SESSION_TTL}")
                self._send_json({"ok": True,
                                 "must_change": self.console.must_change_password()},
                                200, set_cookie=cookie)
            else:
                self._send_json({"ok": False, "error": "账号或密码错误"}, 401)
        elif path == "/api/logout":
            self.console.destroy_session(self._session_token())
            clear = f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            self._send_json({"ok": True}, 200, set_cookie=clear)
        elif path == "/api/password":
            ok, msg = self.console.change_password(
                body.get("old_password", ""), body.get("new_password", ""),
                body.get("confirm", ""))
            self._send_json({"ok": ok, "error": "" if ok else msg}, 200 if ok else 400)
        elif path == "/api/run":
            ok, msg = self.console.trigger_run()
            self._send_json({"started": ok, "message": msg}, 200 if ok else 409)
        elif path == "/api/sites":
            try:
                self.console.save_sites(body)
                self._send_json({"ok": True})
            except (OSError, ValueError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/sites/import":
            try:
                result = self.console.import_sites(body.get("domains", []))
                self._send_json({"ok": True, **result})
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

    def _static_path(self, name: str) -> str:
        return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "static", name)

    def _serve_index(self) -> None:
        static = self._static_path("index.html")
        if not os.path.exists(static):
            self._send_html("<h1>index.html 缺失</h1>")
            return
        with open(static, "r", encoding="utf-8") as f:
            self._send_html(f.read())

    def _serve_login(self) -> None:
        static = self._static_path("login.html")
        if not os.path.exists(static):
            self._send_html("<h1>login.html 缺失</h1>")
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

    console = WebConsole(args.config, args.sites)
    web = console.cfg.web
    host = web.get("host", "127.0.0.1")
    port = int(web.get("port", 8765))

    handler = type("BoundHandler", (Handler,), {"console": console})
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Site Guardian 控制台已启动：http://{host}:{port}")
    if host == "127.0.0.1":
        print("仅本机可访问；外网请走反代，或 SSH 隧道。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
