"""日志溯源采集：聚合 Nginx / 站点 / MySQL / 系统日志的异常线索。

和只看关键字的 ``weblog_check`` 不同，本模块把各类日志解析成结构化指标：

- Nginx 访问日志：状态码分布、按路径/IP 聚合、可疑扫描路径；
- Nginx 错误日志：上游错误、缺文件、权限拒绝等并关联到站点；
- MySQL 慢查询日志：慢查询条数、最慢与扫描行数最大的语句；
- MySQL 错误日志：ERROR / Warning 计数；
- 系统登录日志：SSH 爆破、root 可疑登录；
- 系统日志：segfault / OOM / 关键错误采样。

产出的 ``CheckItem`` 进整机结果；同时把结构化线索汇总到 ``trail`` 字典，
交给 ``analyzer.trail`` 做 AI 溯源诊断。全程只读，单文件读失败不影响其余日志。
"""

import glob
import os
import re
import socket
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from .base import mask, mask_params
from ..models import CheckItem

# -- 自动探测的常见日志位置（宝塔 + 发行版默认），配置未覆盖时兜底 --
ACCESS_CANDIDATE_DIRS = ["/www/wwwlogs"]
ACCESS_CANDIDATE_FILES = [
    "/var/log/nginx/access.log",
    "/www/server/nginx/logs/access.log",
]
ERROR_CANDIDATE_FILES = [
    "/www/server/nginx/logs/error.log",
    "/var/log/nginx/error.log",
]
ERROR_CANDIDATE_DIRS = ["/www/wwwlogs"]
SLOW_CANDIDATES = [
    "/www/server/data/mysql-slow.log",
    "/var/log/mysql/mysql-slow.log",
    "/var/log/mysql/slow.log",
    "/var/lib/mysql/mysql-slow.log",
]
MYSQL_ERR_DIRS = ["/www/server/data", "/var/lib/mysql", "/var/log/mysql"]
AUTH_CANDIDATES = ["/var/log/auth.log", "/var/log/secure"]
SYSLOG_CANDIDATES = ["/var/log/syslog", "/var/log/messages"]

# 回环 / 本机地址不计入攻击者画像（自己访问自己不算扫描）
_LOCAL_IPS = {"127.0.0.1", "::1", "localhost", "0.0.0.0", "unknown"}
try:
    for _info in socket.gethostbyname_ex(socket.gethostname())[2]:
        _LOCAL_IPS.add(_info)
except OSError:
    pass

# 访问日志组合格式：IP - - [time] "METHOD PATH HTTP/x" STATUS BYTES "REF" "UA"
ACCESS_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (?:-|(\d+))'
    r'(?: "([^"]*)" "([^"]*)")?'
)
# Nginx 错误日志：date time [level] pid#tid: msg, client: ip, server: x, request: "..."
ERR_LEVEL_RE = re.compile(r"\[(\w+)\]")
ERR_CLIENT_RE = re.compile(r"client: ([\d.:a-fA-F]+)")
ERR_SERVER_RE = re.compile(r"server: ([^,]+)")
ERR_REQUEST_RE = re.compile(r'request: "([^"]*)"')
SLOW_TIME_RE = re.compile(
    r"Query_time:\s*([\d.]+)\s+Lock_time:\s*([\d.]+)\s+"
    r"Rows_sent:\s*(\d+)\s+Rows_examined:\s*(\d+)"
)
SLOW_USER_RE = re.compile(r"User@Host:\s*(\S+?)@")
AUTH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)"
)
AUTH_OK_RE = re.compile(r"Accepted password for (\S+) from (\S+)")
SYSLOG_KEYWORD_RE = re.compile(
    r"segfault|out of memory|oom|killed process|critical|panic|fatal|"
    r"failed|error|exception", re.I
)

# 可疑扫描 / 入侵探测路径（命中即标记，不等同于已被攻破）
SUSPICIOUS_PATTERNS = [
    ".env", ".git/", "wp-login", "wp-admin", "xmlrpc", "phpmyadmin", "pma/",
    "adminer", "shell", "eval=", "config.php", ".sql", ".bak", ".zip",
    "backup", "/mcp", "struts", "../../", "union select", "cgi-bin",
    "phpinfo", "passwd", "/etc/",
]

DEFAULT_THRESHOLDS = {
    "tail_lines": 2000,
    "access_5xx_warn": 3,
    "access_5xx_crit": 20,
    "access_404_warn": 30,
    "suspicious_warn": 5,
    "error_warn": 10,
    "error_crit": 50,
    "slow_warn": 5,
    "auth_fail_warn": 10,
    "auth_fail_crit": 50,
    "syslog_warn": 10,
    "top_n": 10,
}


def _merge_thresh(cfg: Dict[str, Any]) -> Dict[str, int]:
    th = dict(DEFAULT_THRESHOLDS)
    th.update(cfg.get("thresholds", {}) or {})
    return th


def _readable(path: str) -> bool:
    """文件存在且当前进程可读。"""
    return os.path.isfile(path) and os.access(path, os.R_OK)


def _unread_dir(dirs: List[str]) -> bool:
    """任一候选目录存在但不可读（权限不足，glob 会静默返回空）。"""
    return any(os.path.isdir(d) and not os.access(d, os.R_OK) for d in dirs)


def _tail_lines(path: str, n: int) -> List[str]:
    """只读尾部 n 行；文件不存在或不可读返回空列表。"""
    try:
        size = os.path.getsize(path)
    except OSError:
        return []
    if size == 0:
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            buf: List[str] = []
            for line in f:
                buf.append(line.rstrip("\n"))
                if len(buf) > n:
                    buf.pop(0)
        return buf
    except OSError:
        return []


def _expand(cfg_paths: List[str], candidates: List[str],
            dirs: List[str], glob_suffix: str = "",
            exclude_suffix: str = "") -> List[str]:
    """配置路径优先，缺省时展开候选目录/文件中真实存在的日志。

    ``exclude_suffix`` 用于把同类目录里的另一类日志剔除（例如访问日志
    目录下的 ``*.error.log`` 不应算作访问日志）。
    """
    found: List[str] = []
    seen = set()

    def add(p: str) -> None:
        if p and p not in seen and os.path.isfile(p):
            seen.add(p)
            found.append(p)

    for p in cfg_paths or []:
        add(p)
    for p in candidates:
        add(p)
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for g in glob.glob(os.path.join(d, "*" + glob_suffix)):
            if exclude_suffix and g.endswith(exclude_suffix):
                continue
            if os.path.isfile(g):
                add(g)
    return found


# -- 各日志类型解析 --

def _parse_access(path: str, tail: int, th: Dict[str, int]) -> Dict[str, Any]:
    lines = _tail_lines(path, tail)
    status_counter: Counter = Counter()
    path_counter: Counter = Counter()
    ip_counter: Counter = Counter()
    suspicious: List[Dict[str, str]] = []
    samples: List[str] = []
    bad = 0

    for line in lines:
        m = ACCESS_RE.match(line)
        if not m:
            continue
        ip, _time, method, req_path, status, _bytes, _ref, _ua = m.groups()
        code = int(status)
        status_counter[f"{code // 100}xx"] += 1
        status_counter[str(code)] += 1
        ip_counter[ip] += 1
        if code >= 400:
            path_counter[req_path] += 1
        low = req_path.lower()
        if any(k in low for k in SUSPICIOUS_PATTERNS):
            if len(suspicious) < th["top_n"]:
                suspicious.append({"ip": ip, "path": req_path[:120], "code": str(code)})
        if code >= 500:
            bad += 1
            if len(samples) < 3:
                samples.append(mask_params(line[:240]))

    top_paths = path_counter.most_common(th["top_n"])
    top_ips = [(ip, c) for ip, c in ip_counter.most_common(th["top_n"])]
    return {
        "path": path,
        "total": len(lines),
        "status": dict(status_counter),
        "top_paths": top_paths,
        "top_ips": top_ips,
        "suspicious": suspicious,
        "samples": samples,
        "errors": bad,
        "warn404": status_counter.get("404", 0),
    }


def _parse_error(path: str, tail: int) -> Dict[str, Any]:
    lines = _tail_lines(path, tail)
    levels: Counter = Counter()
    samples: List[str] = []
    by_server: Dict[str, List[str]] = defaultdict(list)

    for line in lines:
        lm = ERR_LEVEL_RE.search(line)
        level = lm.group(1) if lm else "notice"
        levels[level] += 1
        if level in ("error", "crit", "alert", "emerg"):
            server_m = ERR_SERVER_RE.search(line)
            server = server_m.group(1).strip().strip('"') if server_m else ""
            msg = line.split("#0:", 1)[-1][:240] if "#0:" in line else line[:240]
            if server and len(by_server[server]) < 3:
                by_server[server].append(mask_params(msg.strip()))
            if len(samples) < 3:
                samples.append(mask_params(line[:240]))

    return {
        "path": path,
        "total": len(lines),
        "levels": dict(levels),
        "servers": dict(by_server),
        "samples": samples,
        "error_lines": levels.get("error", 0) + levels.get("crit", 0),
    }


def _parse_slow(path: str, tail: int, th: Dict[str, int]) -> Dict[str, Any]:
    lines = _tail_lines(path, tail)
    queries: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    sql_buf: List[str] = []

    def flush() -> None:
        nonlocal cur, sql_buf
        if cur is not None:
            cur["sql"] = mask(" ".join(sql_buf).strip()[:200])
            queries.append(cur)
        cur, sql_buf = None, []

    for line in lines:
        m = SLOW_TIME_RE.search(line)
        if m:
            flush()
            qt, lt, rows_sent, rows_exam = m.groups()
            cur = {
                "query_time": float(qt),
                "lock_time": float(lt),
                "rows_sent": int(rows_sent),
                "rows_examined": int(rows_exam),
                "user": "",
            }
            continue
        um = SLOW_USER_RE.search(line)
        if cur is not None and um:
            cur["user"] = um.group(1)
        if cur is not None and line and not line.startswith("#") \
                and not line.lower().startswith(("use ", "set timestamp")):
            sql_buf.append(line)
    flush()

    slow = sorted(queries, key=lambda q: q["query_time"], reverse=True)
    heaviest = sorted(queries, key=lambda q: q["rows_examined"], reverse=True)
    return {
        "path": path,
        "total": len(queries),
        "slowest": slow[: th["top_n"]],
        "heaviest": heaviest[: th["top_n"]],
    }


def _parse_mysql_error(path: str, tail: int) -> Dict[str, Any]:
    lines = _tail_lines(path, tail)
    levels: Counter = Counter()
    samples: List[str] = []
    for line in lines:
        if "[ERROR]" in line:
            levels["error"] += 1
            if len(samples) < 3:
                samples.append(mask_params(line[:240]))
        elif "[Warning]" in line:
            levels["warning"] += 1
        elif "[System]" in line:
            levels["system"] += 1
    return {
        "path": path,
        "total": len(lines),
        "levels": dict(levels),
        "samples": samples,
        "error_lines": levels.get("error", 0),
    }


def _parse_auth(path: str, tail: int, th: Dict[str, int]) -> Dict[str, Any]:
    lines = _tail_lines(path, tail)
    fail_users: Counter = Counter()
    fail_ips: Counter = Counter()
    fail_total = 0
    success: List[Tuple[str, str]] = []
    for line in lines:
        fm = AUTH_FAIL_RE.search(line)
        if fm:
            user, ip, _port = fm.groups()
            fail_total += 1
            fail_users[user] += 1
            fail_ips[ip] += 1
            continue
        om = AUTH_OK_RE.search(line)
        if om:
            success.append((om.group(1), om.group(2)))
    return {
        "path": path,
        "fail_total": fail_total,
        "fail_users": fail_users.most_common(th["top_n"]),
        "fail_ips": [(ip, c) for ip, c in fail_ips.most_common(th["top_n"])],
        "success": [(u, ip) for u, ip in success[-5:]],
        "samples": [mask_params(x) for x in lines if "Failed password" in x][:3],
    }


def _parse_syslog(path: str, tail: int) -> Dict[str, Any]:
    lines = _tail_lines(path, tail)
    hits: List[str] = []
    samples: List[str] = []
    for line in lines:
        if SYSLOG_KEYWORD_RE.search(line):
            hits.append(line)
            if len(samples) < 3:
                samples.append(mask_params(line[:240]))
    return {
        "path": path,
        "total": len(lines),
        "hits": len(hits),
        "samples": samples,
    }


# -- 分级与线索汇总 --

def _level_for_access(a: Dict[str, Any], th: Dict[str, int]) -> Tuple[str, str]:
    if a["errors"] >= th["access_5xx_crit"]:
        return "crit", f"访问日志出现 {a['errors']} 条 5xx 错误"
    if a["errors"] >= th["access_5xx_warn"]:
        return "warn", f"访问日志有 {a['errors']} 条 5xx 错误"
    if a["warn404"] >= th["access_404_warn"]:
        return "warn", f"404 请求 {a['warn404']} 条，疑似扫描或链接失效"
    if len(a["suspicious"]) >= th["suspicious_warn"]:
        return "warn", f"命中 {len(a['suspicious'])} 条可疑探测路径"
    return "ok", f"访问日志 {a['total']} 条，状态码分布正常"


def _level_for_error(e: Dict[str, Any], th: Dict[str, int]) -> Tuple[str, str]:
    if e["error_lines"] >= th["error_crit"]:
        return "crit", f"错误日志 {e['error_lines']} 条紧急错误"
    if e["error_lines"] >= th["error_warn"]:
        return "warn", f"错误日志 {e['error_lines']} 条错误记录"
    return "ok", f"错误日志未见明显异常（错误 {e['error_lines']} 条）"


def _level_for_slow(s: Dict[str, Any], th: Dict[str, int]) -> Tuple[str, str]:
    if s["total"] >= th["slow_warn"]:
        return "warn", f"慢查询 {s['total']} 条，关注扫描行数大的语句"
    return "ok", f"未见异常慢查询（{s['total']} 条）"


def _level_for_auth(a: Dict[str, Any], th: Dict[str, int]) -> Tuple[str, str]:
    if a["fail_total"] >= th["auth_fail_crit"]:
        return "crit", f"SSH 登录失败 {a['fail_total']} 次，存在暴力破解迹象"
    if a["fail_total"] >= th["auth_fail_warn"]:
        return "warn", f"SSH 登录失败 {a['fail_total']} 次，留意爆破"
    return "ok", f"登录记录正常（失败 {a['fail_total']} 次）"


def _level_for_syslog(s: Dict[str, Any], th: Dict[str, int]) -> Tuple[str, str]:
    if s["hits"] >= th["syslog_warn"]:
        return "warn", f"系统日志 {s['hits']} 条关键字告警"
    return "ok", "系统日志未见明显异常"


ALL_KINDS = ["access", "error", "mysql_slow", "mysql_error", "auth", "syslog"]


def run(system_cfg: Dict[str, Any]) -> Tuple[List[CheckItem], Dict[str, Any]]:
    """采集全部日志，返回 (检查项列表, 结构化溯源线索)。"""
    cfg = system_cfg.get("logtrail", {}) or {}
    if cfg.get("enabled") is False:
        return [], {"enabled": False}
    th = _merge_thresh(cfg)
    tail = int(th["tail_lines"])
    # 哪些日志类型纳入 AI 分析；未勾选的仍采集展示，但不喂给模型（省 token）
    ai_include = [k for k in (cfg.get("ai_include") or ALL_KINDS) if k in ALL_KINDS]

    items: List[CheckItem] = []
    trail: Dict[str, Any] = {"sources": [], "matches": [], "ai_include": ai_include}

    # 主要攻击者来源聚合：IP -> {次数, 行为标签, 典型路径/账号}
    attack_agg: Dict[str, Dict[str, Any]] = {}
    excluded_ips = _LOCAL_IPS | set(cfg.get("exclude_ips", []) or [])

    def _add_attack(ip: str, count: int, behavior: str, detail: str = "") -> None:
        if not ip or ip == "未知" or ip in excluded_ips:
            return
        entry = attack_agg.setdefault(
            ip, {"count": 0, "behaviors": [], "samples": []})
        entry["count"] += count
        if behavior not in entry["behaviors"]:
            entry["behaviors"].append(behavior)
        if detail and len(entry["samples"]) < 3 and detail not in entry["samples"]:
            entry["samples"].append(detail)

    def _unread_item(kind: str, path: str, label: str) -> None:
        msg = f"{label}不可读（权限不足）：{path}"
        it = CheckItem(check=f"logtrail:{kind}", level="warn", message=msg,
                       suggestion="放宽日志目录/文件读权限，或以 root 运行巡检服务后重试。",
                       detail={"kind": kind, "path": path, "readable": False})
        items.append(it)
        trail["sources"].append({"kind": kind, "path": path, "level": "warn",
                                 "summary": msg, "samples": []})

    def _kind_handled(kind: str) -> bool:
        return any(i.detail.get("kind") == kind for i in items)

    # 1) Nginx 访问日志
    access_files = _expand(
        cfg.get("access_logs", []), ACCESS_CANDIDATE_FILES, ACCESS_CANDIDATE_DIRS,
        ".log", exclude_suffix=".error.log")
    for path in access_files:
        if not _readable(path):
            _unread_item("access", path, "Nginx 访问日志")
            continue
        parsed = _parse_access(path, tail, th)
        level, msg = _level_for_access(parsed, th)
        item = CheckItem(check="logtrail:access", level=level, message=msg,
                         suggestion=_access_suggestion(level, parsed),
                         detail={"kind": "access", **parsed})
        items.append(item)
        trail["sources"].append({"kind": "access", "path": path, "level": level,
                                 "summary": msg, "samples": parsed["samples"]})
        if parsed["errors"]:
            trail["matches"].append({
                "type": "http_5xx", "source": path, "level": level,
                "evidence": f"{parsed['errors']} 条 5xx；常见路径："
                            + ", ".join(p for p, _ in parsed["top_paths"][:3]),
            })
        if parsed["suspicious"]:
            for s in parsed["suspicious"]:
                _add_attack(s["ip"], 1, "敏感路径扫描", s["path"])
            top_paths = [s["path"] for s in parsed["suspicious"][:3]]
            trail["matches"].append({
                "type": "suspicious_scan", "source": path, "level": "warn",
                "evidence": f"{len(parsed['suspicious'])} 条可疑探测，"
                            f"主要 IP：{', '.join(i for i, _ in parsed['top_ips'][:3])}；"
                            f"典型路径：{', '.join(top_paths)}",
            })
        # 高频访问来源一并计入攻击者画像（非敏感路径的高频请求也可能是扫描/采集）
        for ip, cnt in parsed["top_ips"][:3]:
            _add_attack(ip, cnt, "高频访问")
    if not _kind_handled("access") and _unread_dir(ACCESS_CANDIDATE_DIRS):
        _unread_item("access", "、".join(ACCESS_CANDIDATE_DIRS), "Nginx 访问日志目录")

    # 2) Nginx 错误日志
    err_files = _expand(
        cfg.get("error_logs", []), ERROR_CANDIDATE_FILES, ERROR_CANDIDATE_DIRS, ".error.log")
    for path in err_files:
        if not _readable(path):
            _unread_item("error", path, "Nginx 错误日志")
            continue
        parsed = _parse_error(path, tail)
        level, msg = _level_for_error(parsed, th)
        item = CheckItem(check="logtrail:error", level=level, message=msg,
                         suggestion=_error_suggestion(level, parsed),
                         detail={"kind": "error", **parsed})
        items.append(item)
        trail["sources"].append({"kind": "error", "path": path, "level": level,
                                 "summary": msg, "samples": parsed["samples"]})
        if parsed["error_lines"]:
            trail["matches"].append({
                "type": "upstream_error", "source": path, "level": level,
                "evidence": f"{parsed['error_lines']} 条错误，"
                            f"关联站点：{', '.join(parsed['servers'].keys()) or '未知'}",
            })
    if not _kind_handled("error") and _unread_dir(ERROR_CANDIDATE_DIRS):
        _unread_item("error", "、".join(ERROR_CANDIDATE_DIRS), "Nginx 错误日志目录")

    # 3) MySQL 慢查询
    slow_files = _expand(cfg.get("mysql_slow_logs", []), SLOW_CANDIDATES, [])
    for path in slow_files:
        if not _readable(path):
            _unread_item("mysql_slow", path, "MySQL 慢查询日志")
            continue
        parsed = _parse_slow(path, tail, th)
        level, msg = _level_for_slow(parsed, th)
        item = CheckItem(check="logtrail:mysql_slow", level=level, message=msg,
                         suggestion=_slow_suggestion(level, parsed),
                         detail={"kind": "mysql_slow", **parsed})
        items.append(item)
        trail["sources"].append({"kind": "mysql_slow", "path": path, "level": level,
                                 "summary": msg})
        if parsed["total"]:
            trail["matches"].append({
                "type": "slow_query", "source": path, "level": level,
                "evidence": f"{parsed['total']} 条慢查询，最慢 {parsed['slowest'][0]['query_time']:.2f}s"
                            if parsed["slowest"] else f"{parsed['total']} 条慢查询",
            })
    if not _kind_handled("mysql_slow") and _unread_dir([os.path.dirname(p) for p in SLOW_CANDIDATES if os.path.isdir(os.path.dirname(p))]):
        _unread_item("mysql_slow", "、".join(SLOW_CANDIDATES), "MySQL 慢查询日志")

    # 4) MySQL 错误日志
    mysql_err_files: List[str] = []
    for d in cfg.get("mysql_error_logs", []) or MYSQL_ERR_DIRS:
        if os.path.isdir(d):
            mysql_err_files.extend(glob.glob(os.path.join(d, "*.err")))
        elif os.path.isfile(d):
            mysql_err_files.append(d)
    seen_err = set()
    for path in mysql_err_files:
        if path in seen_err:
            continue
        seen_err.add(path)
        if not _readable(path):
            _unread_item("mysql_error", path, "MySQL 错误日志")
            continue
        parsed = _parse_mysql_error(path, tail)
        level = "crit" if parsed["error_lines"] else "ok"
        msg = f"MySQL 错误日志 {parsed['error_lines']} 条 ERROR" if parsed["error_lines"] \
            else "MySQL 错误日志未见 ERROR"
        item = CheckItem(check="logtrail:mysql_error", level=level, message=msg,
                         suggestion="核对 ERROR 前后的建库/连接/权限信息，必要时重启对应服务。"
                         if level == "crit" else "",
                         detail={"kind": "mysql_error", **parsed})
        items.append(item)
        trail["sources"].append({"kind": "mysql_error", "path": path, "level": level,
                                 "summary": msg, "samples": parsed["samples"]})
        if parsed["error_lines"]:
            trail["matches"].append({
                "type": "mysql_error", "source": path, "level": "crit",
                "evidence": f"{parsed['error_lines']} 条 ERROR",
            })
    if not _kind_handled("mysql_error") and _unread_dir(MYSQL_ERR_DIRS):
        _unread_item("mysql_error", "、".join(MYSQL_ERR_DIRS), "MySQL 错误日志目录")

    # 5) 系统登录日志（SSH 爆破溯源）
    auth_files = _expand(cfg.get("auth_logs", []), AUTH_CANDIDATES, [])
    for path in auth_files:
        if not _readable(path):
            _unread_item("auth", path, "系统登录日志")
            continue
        parsed = _parse_auth(path, tail, th)
        level, msg = _level_for_auth(parsed, th)
        item = CheckItem(check="logtrail:auth", level=level, message=msg,
                         suggestion=_auth_suggestion(level, parsed),
                         detail={"kind": "auth", **parsed})
        items.append(item)
        trail["sources"].append({"kind": "auth", "path": path, "level": level,
                                 "summary": msg, "samples": parsed["samples"]})
        if parsed["fail_total"]:
            top_ip = parsed["fail_ips"][0] if parsed["fail_ips"] else ("未知", 0)
            top_user = parsed["fail_users"][0][0] if parsed["fail_users"] else "未知账号"
            for ip, cnt in parsed["fail_ips"]:
                _add_attack(ip, cnt, "SSH 暴力破解", f"尝试账号 {top_user}")
            trail["matches"].append({
                "type": "brute_force", "source": path, "level": level,
                "evidence": f"{parsed['fail_total']} 次失败登录，主要来源 {top_ip[0]}"
                            f"（{top_ip[1]} 次），尝试账号：{top_user}",
            })

    # 6) 系统日志
    sys_files = _expand(cfg.get("system_logs", []), SYSLOG_CANDIDATES, [])
    for path in sys_files:
        if not _readable(path):
            _unread_item("syslog", path, "系统日志")
            continue
        parsed = _parse_syslog(path, tail)
        level, msg = _level_for_syslog(parsed, th)
        item = CheckItem(check="logtrail:syslog", level=level, message=msg,
                         suggestion="查看采样记录对应的服务与进程，排除 OOM / 段错误。"
                         if level != "ok" else "",
                         detail={"kind": "syslog", **parsed})
        items.append(item)
        trail["sources"].append({"kind": "syslog", "path": path, "level": level,
                                 "summary": msg, "samples": parsed["samples"]})
        if parsed["hits"]:
            trail["matches"].append({
                "type": "syslog_alert", "source": path, "level": level,
                "evidence": f"{parsed['hits']} 条关键字告警",
            })

    # 主要攻击者画像：按频次取前 5，带来源 IP、行为标签与典型路径/账号
    attackers = sorted(attack_agg.items(), key=lambda kv: -kv[1]["count"])[:5]
    trail["attackers"] = [
        {"ip": ip, "count": e["count"],
         "behaviors": e["behaviors"], "samples": e["samples"]}
        for ip, e in attackers
    ]

    # 兜底：一类日志都没找到时给一条提示，便于发现路径配置问题
    if not items:
        item = CheckItem(check="logtrail", level="warn",
                         message="未探测到任何日志文件，请在配置里核对日志路径",
                         suggestion="在 system.logtrail 下补充 access/error/mysql/auth 日志路径。")
        items.append(item)
        trail["sources"].append({"kind": "none", "level": "warn", "summary": item.message})

    return items, trail


def _access_suggestion(level: str, a: Dict[str, Any]) -> str:
    if level == "ok":
        return ""
    if a["errors"]:
        return "按 top 路径回看上游应用错误日志，确认是代码报错、超时还是后端挂掉，先回滚近期改动。"
    if a["warn404"]:
        return "核对失效链接与路由；404 集中在敏感路径时多为扫描，可在防火墙限流。"
    return "对高频探测 IP 做访问控制，核对是否有真实业务接口被误扫。"


def _error_suggestion(level: str, e: Dict[str, Any]) -> str:
    if level == "ok":
        return ""
    return "按关联站点定位上游：缺文件检查静态资源路径；connect/timed out 看后端进程与资源占用。"


def _slow_suggestion(level: str, s: Dict[str, Any]) -> str:
    if level == "ok":
        return ""
    return "给慢查询涉及的表补索引，优先看 Rows_examined 远大于 Rows_sent 的语句；必要时拆分慢 SQL。"


def _auth_suggestion(level: str, a: Dict[str, Any]) -> str:
    if level == "ok":
        return ""
    if level == "crit":
        return "立即在防火墙限流封掉高频来源，禁用 root 密码登录、改用密钥；检查是否已有成功登录记录。"
    return "关注失败来源 IP，后续可改密钥登录、限制 SSH 来源。"


def check_logtrail(system_cfg: Dict[str, Any]) -> List[CheckItem]:
    """兼容现有采集器调用风格：只返回检查项。"""
    items, _ = run(system_cfg)
    return items
