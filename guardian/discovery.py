"""站点自动发现（通用，不绑定特定面板）。

巡检对象默认靠环境自动探测，手工录入只用于兜底。模块分两层：

1. **环境探测**：判断机器上跑的 Web 服务器（Nginx / Apache / Caddy）、
   是否装了面板（宝塔等），以及实际存在的站点配置目录与网站根目录。
2. **站点发现**：从这些配置里解析域名与站点根目录；配置解析不到时，
   再用常见网站根目录兜底补候选。

全程只读：只列目录、解析配置、必要时调用一次只读的 `-T` / `-S` 命令，
不修改任何站点配置。候选经面板勾选后才纳入巡检，已在清单里的域名不会
被重复导入，也不会覆盖用户已有的自定义配置。
"""

import os
import re
import shutil
import subprocess
from typing import Any, Dict, List, Set

# -- 各来源常见默认路径（可在 config.json 的 general.discover 覆盖） --
DEFAULT_NGINX_DIRS = [
    "/www/server/panel/vhost/nginx",      # 宝塔 Nginx 站点配置
    "/etc/nginx/conf.d",
    "/etc/nginx/sites-enabled",
    "/usr/local/nginx/conf/vhost",
]
DEFAULT_APACHE_DIRS = [
    "/etc/apache2/sites-enabled",
    "/etc/httpd/conf.d",
    "/www/server/panel/vhost/apache",
]
DEFAULT_WEBROOTS = [
    "/www/wwwroot",
    "/var/www/html",
    "/srv/www",
    "/home/wwwroot",
    "/var/www",
]

# 文件名/目录名里直接忽略的系统项
IGNORE_FILE_RE = re.compile(r"(^0\.|\.bak$|\.default\.conf$|phpfpm_status|waf2monitor)", re.I)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
IGNORE_DIRS = {"backups", "default", "_migrate", "tmp", "logs", ".well-known"}

_SERVER_NAME_RE = re.compile(r"server_name\s+([^;]+);")
_ROOT_RE = re.compile(r"root\s+([^;]+);")
# Apache VirtualHost 块
_VHOST_BLOCK_RE = re.compile(r"<VirtualHost[^>]*>([\s\S]*?)</VirtualHost>", re.I)
_SERVERNAME_RE = re.compile(r"ServerName\s+([^\s#]+)", re.I)
_DOCROOT_RE = re.compile(r"DocumentRoot\s+\"?([^\s#\"]+)", re.I)


def _clean_token(token: str) -> str:
    return token.strip().strip('"').strip("'").strip().lower().rstrip(".")


def _is_domain(token: str) -> bool:
    if not token or token in ("_", "localhost", "phpmyadmin"):
        return False
    if IP_RE.match(token):
        return False
    return "." in token


def _make_candidate(domain: str, root: str, source: str, alt: List[str]) -> Dict[str, Any]:
    return {
        "domain": domain,
        "name": domain,
        "scheme": "https",
        "path": "/",
        "root": root,
        "source": source,
        "alt_names": alt,
        "expected_status": [200],
        "enabled": True,
        "tags": [],
    }


# -- 环境探测 --

def detect_environment(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """探测 Web 服务器、面板与可用目录。只做存在性判断，不改系统。"""
    web_server = "unknown"
    if shutil.which("nginx"):
        web_server = "nginx"
    elif shutil.which("apache2ctl") or shutil.which("apache2"):
        web_server = "apache"
    elif shutil.which("httpd"):
        web_server = "httpd"
    elif shutil.which("caddy"):
        web_server = "caddy"

    panel = "none"
    if os.path.isdir("/www/server/panel"):
        panel = "baota"

    nginx_dirs = [d for d in cfg.get("nginx_dirs", DEFAULT_NGINX_DIRS) if os.path.isdir(d)]
    apache_dirs = [d for d in cfg.get("apache_dirs", DEFAULT_APACHE_DIRS) if os.path.isdir(d)]
    webroots = [d for d in cfg.get("webroot_dirs", DEFAULT_WEBROOTS) if os.path.isdir(d)]

    return {
        "web_server": web_server,
        "panel": panel,
        "nginx_dirs": nginx_dirs,
        "apache_dirs": apache_dirs,
        "webroots": webroots,
    }


def _run_readonly(cmd: List[str], timeout: int = 8) -> str:
    """跑一条只读探测命令，失败/超时/无权限都返回空串，不抛异常。"""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return ""


# -- Nginx --

def _iter_server_blocks(text: str):
    """按大括号深度切出顶层 ``server { ... }`` 块，避免多站点配置混在一起。"""
    idx = 0
    while True:
        m = re.search(r"\bserver\s*\{", text[idx:])
        if not m:
            return
        start = idx + m.end() - 1  # 指向 '{'
        depth = 0
        j = start
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        yield text[start:j + 1]
        idx = j + 1


def _parse_nginx_text(text: str, source: str) -> List[Dict[str, Any]]:
    roots = _ROOT_RE.findall(text)
    root = _clean_token(roots[0]) if roots else ""
    domains: List[str] = []
    for raw in _SERVER_NAME_RE.findall(text):
        for tok in raw.split():
            tok = _clean_token(tok)
            if _is_domain(tok) and tok not in domains:
                domains.append(tok)
    if not domains:
        return []
    return [_make_candidate(domains[0], root, source, domains[1:])]


def _scan_nginx_dirs(dirs: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for folder in dirs:
        try:
            entries = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in entries:
            if not name.endswith(".conf") or IGNORE_FILE_RE.search(name):
                continue
            full = os.path.join(folder, name)
            if not os.path.isfile(full):
                continue
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            for block in _iter_server_blocks(text):
                for site in _parse_nginx_text(block, "nginx"):
                    if site["domain"] not in seen:
                        seen.add(site["domain"])
                        out.append(site)
    return out


def _nginx_dump() -> List[Dict[str, Any]]:
    """导出完整 Nginx 配置再按 server 块解析。

    面板配置目录常只有 root 可读，普通进程列不开目录；这里优先
    ``sudo -n nginx -T``（只读导出），失败再退回到普通 ``nginx -T``。
    """
    if not shutil.which("nginx"):
        return []
    dump = ""
    if shutil.which("sudo"):
        dump = _run_readonly(["sudo", "-n", "nginx", "-T"])
    if not dump:
        dump = _run_readonly(["nginx", "-T"])
    if not dump:
        return []
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for block in _iter_server_blocks(dump):
        for site in _parse_nginx_text(block, "nginx"):
            if site["domain"] not in seen:
                seen.add(site["domain"])
                out.append(site)
    return out


# -- Apache --

def _parse_apache_text(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for block in _VHOST_BLOCK_RE.findall(text):
        names = [_clean_token(m) for m in _SERVERNAME_RE.findall(block)]
        names = [n for n in names if _is_domain(n)]
        if not names:
            continue
        roots = _DOCROOT_RE.findall(block)
        root = _clean_token(roots[0]) if roots else ""
        main = names[0]
        if main not in seen:
            seen.add(main)
            out.append(_make_candidate(main, root, "apache", names[1:]))
    return out


def _scan_apache_dirs(dirs: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for folder in dirs:
        try:
            entries = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in entries:
            full = os.path.join(folder, name)
            if not os.path.isfile(full):
                continue
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            for site in _parse_apache_text(text):
                if site["domain"] not in seen:
                    seen.add(site["domain"])
                    out.append(site)
    return out


# -- 目录兜底 --

def _scan_webroots(roots: List[str], known: Set[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for base in roots:
        try:
            entries = sorted(os.listdir(base))
        except OSError:
            continue
        for name in entries:
            if name in IGNORE_DIRS or name.startswith("."):
                continue
            full = os.path.join(base, name)
            if not os.path.isdir(full):
                continue
            domain = name.lower().rstrip(".")
            if not _is_domain(domain) or domain in known:
                continue
            out.append(_make_candidate(domain, full, "dir", []))
    return out


def discover(cfg: Dict[str, Any], existing: Set[str]) -> Dict[str, Any]:
    """扫描环境，返回 ``{environment, candidates}``。

    ``cfg`` 为 ``general.discover`` 小节；路径缺省回落到常见默认值。
    每个候选带 ``already`` 标记是否已在巡检清单中。
    """
    env = detect_environment(cfg)

    candidates: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for site in _scan_nginx_dirs(env["nginx_dirs"]):
        if site["domain"] not in seen:
            seen.add(site["domain"])
            candidates.append(site)
    for site in _nginx_dump():
        if site["domain"] not in seen:
            seen.add(site["domain"])
            candidates.append(site)
    for site in _scan_apache_dirs(env["apache_dirs"]):
        if site["domain"] not in seen:
            seen.add(site["domain"])
            candidates.append(site)

    if cfg.get("include_dir_fallback", True):
        for site in _scan_webroots(env["webroots"], seen):
            seen.add(site["domain"])
            candidates.append(site)

    for site in candidates:
        site["already"] = site["domain"] in existing

    return {"environment": env, "candidates": candidates}
