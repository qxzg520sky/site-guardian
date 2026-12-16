"""PHP WebShell / 恶意脚本静态特征扫描（只读，不删不改）。

按文件名与内容特征加权打分，阈值分级：
- 分数 >= 80：高危（crit），优先取证处理；
- 30 ~ 79：中低危（warn），打开人工核对；
- < 30：忽略，避免把正常业务代码刷成一片红。

设计参照常见一句话木马 / 大马 / 加壳 / 反弹 Shell 特征；纯静态特征有天花板，
变量拼接函数名（如 ``$k($p,...)``）这类混淆查不出来，结果只作「可疑」提示，
是否处理仍需人工判断。
"""

import hashlib
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from ..models import CheckItem

# 默认跳过的第三方 / 缓存目录名（扫描目录名命中即整目录跳过）
DEFAULT_EXCLUDE = {
    ".git", ".svn", ".hg", "node_modules", "vendor", "runtime", "cache",
    ".well-known", "bower_components", "tests", "test", "thirdparty", "thumb",
}
PHP_EXTS = (".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phps")
MAX_BYTES = 2 * 1024 * 1024  # 超过 2MB 只读前 500 行，避免大文件拖垮巡检

HIGH_SCORE = 80
MED_SCORE = 30

# (标签, 分值, 正则, 说明)；正则为 None 表示需组合判断，见 _hit_rules
_RULES: List[Tuple[str, int, Optional[re.Pattern], str]] = [
    ("ONE_LINER", 80,
     re.compile(r"eval\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b", re.I),
     "eval 直接执行请求参数（典型一句话木马）"),
    ("EVAL_DECODE", 60,
     re.compile(r"eval\s*\(\s*@?\s*(?:gzinflate|gzuncompress|base64_decode|str_rot13|urldecode)\b", re.I),
     "eval 执行解码后的代码（加壳木马）"),
    ("CMD_INPUT", 55,
     re.compile(r"(?:system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*\$_(?:GET|POST|REQUEST)\b", re.I),
     "命令执行函数参数直接取自请求"),
    ("CMD_EXEC", 20,
     # 负向后顾排除 PDO 的 ``->exec(``，那是数据库方法不是 PHP 命令执行
     re.compile(r"(?<![>])(?:system|shell_exec|passthru|popen|proc_open)\s*\(", re.I),
     "出现系统命令执行函数"),
    ("FILE_MANAGER", 45,
     re.compile(r"(?:file_put_contents|fwrite|unlink|rename|chmod|mkdir)\s*\(\s*\$_(?:GET|POST|REQUEST)\b", re.I),
     "文件管理操作参数取自请求（网页大马特征）"),
    ("REVERSE", 50,
     re.compile(r"\b(?:fsockopen|stream_socket_client|socket_create|stream_socket_server)\b", re.I),
     "疑似向外建立连接（反弹 Shell 特征）"),
]
_PACKED_DECODE = re.compile(r"base64_decode", re.I)
_PACKED_UNPACK = re.compile(r"gzinflate|gzuncompress|str_rot13|gzdecode", re.I)
_HEX_OBFUSC = re.compile(r"\\x[0-9a-fA-F]{2}")


def _read_lines(path: str) -> Tuple[List[str], int, bool]:
    """读取文件行；返回 (行列表, 字节数, 是否被截断)。读失败返回空。"""
    try:
        size = os.path.getsize(path)
        truncated = size > MAX_BYTES
        lines: List[str] = []
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= 500:
                    truncated = True
                    break
                lines.append(line.rstrip("\n"))
        return lines, size, truncated
    except OSError:
        return [], 0, False


def _md5(path: str) -> str:
    try:
        h = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _score_file(path: str) -> Optional[Dict[str, Any]]:
    lines, size, truncated = _read_lines(path)
    if not lines:
        return None

    hits: List[Dict[str, str]] = []
    score = 0
    first_line = 0
    joined = "\n".join(lines)

    for tag, pts, pattern, desc in _RULES:
        if pattern is None:
            continue
        for idx, line in enumerate(lines, start=1):
            if pattern.search(line):
                # exec 命中再排除一次 PDO 调用
                if tag == "CMD_EXEC" and "->exec" in line:
                    continue
                hits.append({"tag": tag, "desc": desc, "line": idx})
                score += pts
                if first_line == 0:
                    first_line = idx
                break

    # 组合特征：base64_decode 外面又套解压/变形（加壳标准写法）
    if _PACKED_DECODE.search(joined) and _PACKED_UNPACK.search(joined):
        hits.append({"tag": "PACKED", "desc": "base64_decode 套 gzinflate/str_rot13 等解压（加壳）", "line": first_line or 1})
        score += 40

    # 十六进制混淆：连续大量 \xNN
    if len(_HEX_OBFUSC.findall(joined)) >= 8:
        hits.append({"tag": "HEX_OBFUSC", "desc": "整段代码十六进制转义混淆", "line": first_line or 1})
        score += 35

    # 短文件名伪装（1~2 字符的 .php）且已有危险命中，再加权
    stem = os.path.splitext(os.path.basename(path))[0]
    if hits and len(stem) <= 2:
        hits.append({"tag": "SPLIT_NAME", "desc": "文件名过短，疑似伪装", "line": first_line or 1})
        score += 15

    if score < MED_SCORE:
        return None

    return {
        "path": path,
        "score": score,
        "level": "crit" if score >= HIGH_SCORE else "warn",
        "hits": hits,
        "first_line": first_line,
        "size": size,
        "md5": _md5(path),
        "truncated": truncated,
    }


def _iter_php_files(root: str, exclude: set) -> List[str]:
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude and not d.startswith(".")]
        for name in filenames:
            if name.lower().endswith(PHP_EXTS):
                found.append(os.path.join(dirpath, name))
    return found


def check_webshells(system_cfg: Dict[str, Any]) -> List[CheckItem]:
    """扫描配置里的站点目录，返回 WebShell 可疑项；未配置目录时返回空。"""
    scan_dirs: List[str] = system_cfg.get("scan_dirs", []) or []
    if not scan_dirs:
        return []

    exclude = set(DEFAULT_EXCLUDE)
    for extra in system_cfg.get("scan_exclude", []) or []:
        exclude.add(os.path.basename(extra.rstrip("/")))

    items: List[CheckItem] = []
    for directory in scan_dirs:
        item = CheckItem(check="webshell", detail={"dir": directory})
        if not directory or not os.path.isdir(directory):
            item.level = "warn"
            item.message = f"扫描目录不存在：{directory}"
            item.suggestion = "核对站点文件目录路径是否配置正确。"
            items.append(item)
            continue

        files = _iter_php_files(directory, exclude)
        suspicious: List[Dict[str, Any]] = []
        for fp in files:
            result = _score_file(fp)
            if result:
                suspicious.append(result)

        high = [s for s in suspicious if s["level"] == "crit"]
        medium = [s for s in suspicious if s["level"] == "warn"]

        item.detail.update({
            "scanned": len(files),
            "high": len(high),
            "medium": len(medium),
            "files": suspicious[:20],
        })

        if high:
            item.level = "crit"
            item.message = f"发现 {len(high)} 个高危可疑脚本（扫描 {len(files)} 个 PHP 文件）"
            item.suggestion = "先备份取证，核对命中特征与访问日志，找到上传入口后再处理；不要直接删未确认的文件。"
        elif medium:
            item.level = "warn"
            item.message = f"{len(medium)} 个中低危可疑脚本，待人工核对（扫描 {len(files)} 个 PHP 文件）"
            item.suggestion = "打开文件确认是否为正常业务代码；第三方插件目录可加入 scan_exclude 排除。"
        else:
            item.level = "ok"
            item.message = f"扫描 {len(files)} 个 PHP 文件，未发现可疑脚本"
        items.append(item)

    return items
