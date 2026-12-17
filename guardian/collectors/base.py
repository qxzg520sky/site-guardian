"""采集层公共工具：子进程调用、HTTP 请求、脱敏。"""

import re
import subprocess
import time
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional, Tuple

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PARAM_RE = re.compile(r"([?&])[^ =\s]+=[^\s&]*")


def run(cmd: List[str], timeout: int = 20) -> Tuple[int, str, str]:
    """执行只读命令，返回 (返回码, 标准输出, 标准错误)。失败不抛异常。"""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:  # noqa: BLE001 - 采集要容错，不能让一轮巡检崩掉
        return 1, "", str(exc)


def mask(text: str) -> str:
    """脱敏：IPv4 替换为 x.x.x.x，URL 查询参数替换为 ***。"""
    if not text:
        return ""
    text = _IP_RE.sub("x.x.x.x", text)
    text = _PARAM_RE.sub(r"\1***=***", text)
    return text


def mask_params(text: str) -> str:
    """只打码 URL 查询参数，保留来源 IP（便于溯源定位攻击者）。"""
    if not text:
        return ""
    return _PARAM_RE.sub(r"\1***=***", text)


def http_get(url: str, timeout: int, headers: Dict[str, str]) -> Dict[str, Any]:
    """发起一次 GET，跟随重定向，返回状态码、最终 URL、耗时、错误。"""
    req = urllib.request.Request(url, headers=headers, method="GET")
    started = time.time()
    result: Dict[str, Any] = {"url": url, "ok": False}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result["status"] = resp.getcode()
            result["final_url"] = resp.geturl()
            result["elapsed"] = round(time.time() - started, 3)
            result["ok"] = 200 <= result["status"] < 400
    except urllib.error.HTTPError as exc:
        result["status"] = exc.code
        result["final_url"] = url
        result["elapsed"] = round(time.time() - started, 3)
        result["error"] = mask(str(exc))
    except Exception as exc:  # noqa: BLE001
        result["status"] = 0
        result["elapsed"] = round(time.time() - started, 3)
        result["error"] = mask(str(exc))
    return result


def parse_size_mb(text: str) -> Optional[float]:
    """把 ``free -m`` / ``df -h`` 一类文本粗略转成 MB，失败返回 None。"""
    m = re.search(r"(\d+(?:\.\d+)?)", text)
    return float(m.group(1)) if m else None
