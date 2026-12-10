#!/usr/bin/env bash
# =============================================================================
# stop.sh —— 停止服务
#
# 注意：默认**保留** pf 转发锚点。手机 DNS 指向本机时，一旦卸载转发，
#       手机所有解析都会超时（表现为"手机突然没网"）。
#       要彻底撤掉，用: ./scripts/stop.sh --with-pf
#
# 用法:
#   ./scripts/stop.sh            # 停容器，保留 pf
#   ./scripts/stop.sh --with-pf  # 停容器 + 卸载 pf 锚点
# =============================================================================
set -uo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

WITH_PF=0
for a in "$@"; do
    case "$a" in
        --with-pf) WITH_PF=1 ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    esac
done

cd "$PROJECT_DIR"

echo "[停止] docker compose down ..."
docker compose down --remove-orphans

if [[ $WITH_PF -eq 1 ]]; then
    echo "[pf] 卸载锚点 $ANCHOR_NAME ..."
    if pf_unload; then ok "pf 锚点已卸载"; else bad "pf 锚点卸载失败（可能需要 sudo）"; fi
else
    warn "pf 锚点保留：若手机仍把 DNS 指到本机，请把手机 DNS 改回「自动」"
fi

echo "[完成] 服务已停止"
