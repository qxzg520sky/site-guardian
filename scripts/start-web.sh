#!/bin/bash
# 启动内置 Web 控制台（标准库，零第三方依赖）。
# 用法: ./scripts/start-web.sh
# 可选环境变量: PYTHON_BIN、CONFIG、SITES
set -euo pipefail

BASE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYTHON_BIN=${PYTHON_BIN:-python3}
CONFIG=${CONFIG:-$BASE_DIR/config.json}
SITES=${SITES:-$BASE_DIR/sites.json}

cd "$BASE_DIR"
exec "$PYTHON_BIN" -m guardian.web.server --config "$CONFIG" --sites "$SITES"
