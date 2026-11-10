#!/usr/bin/env bash
# =============================================================================
# status.sh - 查看服务运行状态与端口占用
# 用法: ./scripts/status.sh
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_DIR"

echo "========================================"
echo " 容器状态"
echo "========================================"
docker compose ps

echo ""
echo "========================================"
echo " 关键端口监听"
echo "========================================"
for port in 8053 3001 8082 8081; do
    if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1 || \
       lsof -nP -iUDP:$port >/dev/null 2>&1; then
        echo "  [监听中] 端口 $port"
    else
        echo "  [未监听] 端口 $port"
    fi
done

echo ""
echo "========================================"
echo " mitmproxy 拦截日志（最近 20 条）"
echo "========================================"
BLOCKED_LOG="$PROJECT_DIR/mitmproxy/certs/blocked.log"
if [[ -f "$BLOCKED_LOG" ]]; then
    tail -20 "$BLOCKED_LOG"
else
    echo "  暂无拦截记录（日志文件: ${BLOCKED_LOG}）"
fi


echo "===== 1. 应用防火墙总开关 ====="
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
echo "===== 2. 隐身模式 ====="
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode
echo "===== 3. 是否阻止所有传入连接 ====="
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getblockall
echo "===== 4. 已允许/阻止的程序列表(找 docker/python/mitm) ====="
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --listapps
echo "===== 5. pf 全局是否启用 + 规则计数 ====="
sudo pfctl -s info | head -5
sudo pfctl -s nat
sudo pfctl -a adguard -s nat

sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockall off
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode off
# 放行 Docker 的端口转发后端进程（如果之前被你点过"拒绝"）
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /Applications/Docker.app/Contents/MacOS/com.docker.backend

sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off
