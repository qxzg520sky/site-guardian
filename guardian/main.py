"""Site Guardian 命令行入口。

用法示例::

    python3 guardian/main.py --config config.json --sites sites.json
    python3 guardian/main.py --dry-run          # 只落报告，不推送
    python3 guardian/main.py --only example.com # 只巡检单个站点

退出码：0 全部正常；1 存在需关注；2 存在紧急项；3 配置/运行错误。
"""

import argparse
import os
import sys
from datetime import datetime
from typing import Any, Dict, List

from . import report as report_mod
from .analyzer import ai, rules, trail
from .collectors import (
    backup_check, cert_check, database_check, http_check,
    process_check, system_check, weblog_check, webshell_check,
    logtrail_check,
)
from .config import Config
from .models import HostResult, Report, SiteResult
from .notify.dedup import Deduper
from .notify.email_notify import EmailNotifier
from .notify.file_notify import FileNotifier
from .notify.sms_notify import SmsNotifier
from .notify.webhook_notify import WebhookNotifier


def _parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="通用多站点巡检与告警")
    parser.add_argument("--config", default="config.json", help="全局配置路径")
    parser.add_argument("--sites", default="sites.json", help="站点清单路径")
    parser.add_argument("--dry-run", action="store_true", help="只生成报告，不推送通知")
    parser.add_argument("--no-ai", action="store_true", help="跳过模型调用，只用规则汇总")
    parser.add_argument("--only", default="", help="只巡检指定域名")
    parser.add_argument("--report-dir", default="", help="覆盖报告输出目录")
    return parser.parse_args(argv)


def _collect_host(cfg: Config, trail_ctx: Dict[str, Any]) -> HostResult:
    host = HostResult()
    severity = cfg.severity
    system = cfg.system
    for item in system_check.check_system(severity):
        host.add(item)
    for item in process_check.check_processes(system):
        host.add(item)
    for item in database_check.check_databases(system):
        host.add(item)
    for item in backup_check.check_backups(system, severity):
        host.add(item)
    for item in weblog_check.check_web_logs(system):
        host.add(item)
    for item in webshell_check.check_webshells(system):
        host.add(item)
    # 日志溯源：结构化线索汇总进 trail_ctx，供 AI 诊断做关联分析
    trail_items, collected = logtrail_check.run(system)
    trail_ctx.update(collected)
    for item in trail_items:
        host.add(item)
    return host


def _collect_sites(cfg: Config, only: str) -> List[SiteResult]:
    results: List[SiteResult] = []
    general = cfg.general
    severity = cfg.severity
    for site in cfg.sites:
        if not site.get("enabled", True):
            continue
        if only and site["domain"] != only:
            continue
        sr = SiteResult(name=site.get("name", site["domain"]), domain=site["domain"])
        sr.add(http_check.check_http(site, general))
        sr.add(cert_check.check_cert(site, severity))
        results.append(sr)
    return results


def run(cfg: Config, dry_run: bool, no_ai: bool, only: str) -> Report:
    report = Report(timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    trail_ctx: Dict[str, Any] = {}
    host = _collect_host(cfg, trail_ctx)
    report.host = host
    report.bump_overall(host.level)

    sites = _collect_sites(cfg, only)
    report.sites = sites
    for sr in sites:
        report.bump_overall(sr.level)

    report.raw_metrics["logtrail"] = trail_ctx
    report_dict = report.to_dict()

    summary = ""
    if not no_ai:
        summary = ai.summarize(report_dict, cfg.ai)
    if not summary:
        summary = rules.summarize_by_rules(report_dict)
    report.ai_summary = summary

    # AI 日志溯源诊断：关联各类日志线索，给根因与处置建议
    if no_ai:
        report.ai_trail = trail.rules_fallback(report_dict, trail_ctx)
    else:
        report.ai_trail = trail.diagnose(report_dict, cfg.ai, trail_ctx)

    return report


def _notify(cfg: Config, report: Report, dry_run: bool) -> None:
    report_dict = report.to_dict()
    findings = report_mod.collect_findings(report_dict)
    site_name = cfg.general.get("site_name", "服务器")
    body = report_mod.build_markdown(report_dict)
    brief = report_mod.build_brief(report_dict, site_name)
    title = report_mod.build_title(report_dict, site_name)

    report_dir = cfg.report_dir()
    FileNotifier(cfg.notify.get("file", {}), report_dir).send(
        title, body, report.overall_level, report_dict)

    if dry_run:
        return

    # 全正常时默认不推送；需要每次都收到可在 general.notify_on_ok 开启
    notify_on_ok = bool(cfg.general.get("notify_on_ok", False))
    if not findings and not notify_on_ok:
        return

    deduper = Deduper(os.path.join(report_dir, ".state.json"),
                       int(cfg.notify.get("cooldown_minutes", 60)))
    pending = [f for f in findings
               if not deduper.is_cooling(Deduper.make_key(f["level"], f["scope"],
                                                           f["check"], f["message"]))]
    if not pending and not notify_on_ok:
        return

    if pending:
        for f in pending:
            deduper.mark(Deduper.make_key(f["level"], f["scope"], f["check"], f["message"]))

    notifiers = [
        EmailNotifier(cfg.notify.get("email", {})),
        WebhookNotifier(cfg.notify.get("webhook", {})),
        SmsNotifier(cfg.notify.get("sms", {})),
    ]
    for notifier in notifiers:
        if notifier.enabled:
            notifier.send(title, brief, report.overall_level, report_dict)


def main(argv: List[str]) -> int:
    args = _parse_args(argv)
    try:
        cfg = Config.load(args.config, args.sites)
        if args.report_dir:
            cfg.general["report_dir"] = args.report_dir
    except (OSError, ValueError) as exc:
        print(f"配置加载失败: {exc}", file=sys.stderr)
        return 3

    try:
        report = run(cfg, dry_run=args.dry_run, no_ai=args.no_ai, only=args.only)
        _notify(cfg, report, dry_run=args.dry_run)
    except Exception as exc:  # noqa: BLE001 - 顶层兜底，避免 cron 静默失败
        print(f"巡检运行出错: {exc}", file=sys.stderr)
        return 3

    level = report.overall_level
    print(report_mod.build_title(report.to_dict(), cfg.general.get("site_name", "服务器")))
    if level == "crit":
        return 2
    if level == "warn":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
