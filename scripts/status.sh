#!/usr/bin/env bash
# =============================================================================
# status.sh —— 查看运行状态（**只读**，不会修改任何系统设置）
# 深度体检请用: ./scripts/doctor.sh
# =============================================================================
set -uo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

cd "$PROJECT_DIR"

echo "========================================"
echo " 容器状态"
echo "========================================"
docker compose ps 2>/dev/null || echo "  (Docker 未运行)"

echo ""
echo "========================================"
echo " 端口监听 / 手机应填地址"
echo "========================================"
for port in 8053 3001 8082 8081; do
    if port_listening "$port"; then echo "  [监听中] $port"; else echo "  [未监听] $port"; fi
done
IP="$(lan_ip)"
echo "  局域网 IP : ${IP:-(未取到)}"
echo "  手机 DNS  : ${IP} (53)  或  ${IP}:8053"
echo "  手机代理  : ${IP}:8082"

echo ""
echo "========================================"
echo " 功能自测（只读）"
echo "========================================"
if dns_ok 127.0.0.1 8053; then echo "  DNS 8053      : 正常"; else echo "  DNS 8053      : 异常"; fi
if dns_block_ok 127.0.0.1 8053; then echo "  广告域名沉洞  : 生效"; else echo "  广告域名沉洞  : 未生效"; fi
if proxy_ok 127.0.0.1 8082; then echo "  代理 8082     : 可出网"; else echo "  代理 8082     : 不可用"; fi
if pf_live; then echo "  局域网 53 转发: 生效"; else echo "  局域网 53 转发: 未生效（手机 DNS 会超时）"; fi

echo ""
echo "========================================"
echo " 最近拦截记录（mitmproxy block_ads）"
echo "========================================"
BLOCKED_LOG="$PROJECT_DIR/mitmproxy/certs/blocked.log"
if [[ -f "$BLOCKED_LOG" ]]; then
    tail -10 "$BLOCKED_LOG"
else
    echo "  暂无（${BLOCKED_LOG}）"
fi

echo ""
echo "  深度体检: ./scripts/doctor.sh"
