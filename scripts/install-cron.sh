#!/bin/bash
# 把巡检任务安装到当前用户的 crontab（幂等，重复执行不会叠加）。
# 用法:
#   ./scripts/install-cron.sh              # 默认每 5 分钟一轮
#   ./scripts/install-cron.sh "30 7 * * *" # 自定义 cron 表达式
# 可选环境变量: PYTHON_BIN、CONFIG、SITES
set -euo pipefail

BASE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYTHON_BIN=${PYTHON_BIN:-python3}
CONFIG=${CONFIG:-$BASE_DIR/config.json}
SITES=${SITES:-$BASE_DIR/sites.json}
INTERVAL=${1:-"*/5 * * * *"}

mkdir -p "$BASE_DIR/reports"
LINE="$INTERVAL cd $BASE_DIR && $PYTHON_BIN -m guardian.main --config $CONFIG --sites $SITES >> $BASE_DIR/reports/cron.log 2>&1"

( crontab -l 2>/dev/null | grep -v "guardian.main" || true ; echo "$LINE" ) | crontab -
echo "已安装巡检 cron："
echo "  $LINE"
