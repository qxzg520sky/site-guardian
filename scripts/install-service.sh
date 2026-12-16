#!/bin/bash
# 把 Web 控制台安装为 systemd 常驻服务（开机自启、崩溃后 5 秒自动重启）。
# 用法:
#   sudo ./scripts/install-service.sh
# 可选环境变量: USER、GROUP、PYTHON_BIN
set -euo pipefail

BASE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SERVICE=site-guardian.service
UNIT=/etc/systemd/system/$SERVICE
RUN_USER=${USER:-$(id -un)}
RUN_GROUP=${GROUP:-$(id -gn)}
PYTHON_BIN=${PYTHON_BIN:-python3}
PYTHON_BIN=$(command -v "$PYTHON_BIN")

sed -e "s|__USER__|$RUN_USER|g" \
    -e "s|__GROUP__|$RUN_GROUP|g" \
    -e "s|__WORKING_DIR__|$BASE_DIR|g" \
    -e "s|__PYTHON_BIN__|$PYTHON_BIN|g" \
    "$BASE_DIR/scripts/site-guardian.service" > "/tmp/$SERVICE"

sudo cp "/tmp/$SERVICE" "$UNIT"
rm -f "/tmp/$SERVICE"

sudo systemctl daemon-reload
sudo systemctl enable "$SERVICE"
# 启动失败不阻断安装：多数情况是端口占用或配置问题，先落好单元再排查
if ! sudo systemctl start "$SERVICE"; then
  echo "提示：$SERVICE 未能自动启动，排查后可执行：sudo systemctl start $SERVICE"
fi

echo "已安装 $SERVICE（用户=$RUN_USER，目录=$BASE_DIR）"
echo "  查看状态: systemctl status $SERVICE"
echo "  实时日志: journalctl -u $SERVICE -f"
echo "  重启服务: sudo systemctl restart $SERVICE"
