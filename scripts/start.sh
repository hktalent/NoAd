#!/usr/bin/env bash
# =============================================================================
# start.sh —— 启动 AdGuardHome + mitmproxy，并做完整可用性自检
#
# 与旧版的差别（旧版"启动了但其实不可用"的根源）：
#   1. 旧版只 docker compose up -d，从不加载 pf 锚点 —— 重启后 53 端口不再转发，
#      手机 DNS 全部超时，表现为"服务不可用"；
#   2. 旧版不做健康检查，容器 Up 了但 AdGuard 还没 ready 就打印"已启动"；
#   3. 旧版不提示局域网 IP，Mac 的 DHCP 地址一变（192.168.0.128 -> .135），
#      手机里配的代理/DNS 就全部指向一个不存在的地址。
#
# 用法:
#   ./scripts/start.sh            # 启动 + 自检（会请求 sudo 以加载 pf）
#   ./scripts/start.sh --no-pf    # 不加载 pf（仅用 8053 端口时）
# =============================================================================
set -uo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

USE_PF=1
for a in "$@"; do
    case "$a" in
        --no-pf) USE_PF=0 ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    esac
done

cd "$PROJECT_DIR"

echo "========================================"
echo " 启动 AdGuardHome + mitmproxy"
echo "========================================"

if ! docker info >/dev/null 2>&1; then
    bad "Docker 未运行：请先启动 Docker Desktop"
    exit 1
fi

echo "[1/4] docker compose up -d ..."
docker compose up -d --remove-orphans || { bad "docker compose 启动失败"; exit 1; }

echo "[2/4] 等待 AdGuardHome 就绪（DNS 8053 / Web 3001）..."
AG_READY=0
for _ in $(seq 1 30); do
    if dns_ok 127.0.0.1 8053; then AG_READY=1; break; fi
    sleep 1
done
if [[ $AG_READY -eq 1 ]]; then ok "AdGuardHome DNS 已应答"; else bad "AdGuardHome DNS 60s 内未应答（看 docker compose logs adguardhome）"; fi

echo "[3/4] 等待 mitmproxy 就绪（代理 8082）..."
MP_READY=0
for _ in $(seq 1 20); do
    if proxy_ok 127.0.0.1 8082; then MP_READY=1; break; fi
    sleep 1
done
if [[ $MP_READY -eq 1 ]]; then ok "mitmproxy 代理可用"; else bad "mitmproxy 20s 内未就绪（看 docker compose logs mitmproxy）"; fi

echo "[4/4] 加载 pf 端口转发（en0:53 -> 8053）..."
IP="$(lan_ip)"
if [[ $USE_PF -eq 0 ]]; then
    warn "已跳过（--no-pf）：此时手机必须把 DNS 指到 8053 端口"
elif pf_live; then
    ok "pf 转发已在生效"
elif ! pf_referenced; then
    # 2026-12-08：这是"pf 已加载但 53 仍不通"的真正原因
    bad "/etc/pf.conf 里没有 adguard 的 anchor 引用 → 规则是死的，53 永不转发"
    echo "         一次性修复（需输入密码，之后重启也有效）："
    echo "           sudo ./scripts/pf-install.sh"
    echo "         临时替代：手机把 DNS 指向 ${IP:-<局域网IP>}:8053（iOS 不支持自定义端口则不可用）"
else
    pf_load
    rc=$?
    if [[ $rc -eq 0 ]] && pf_live; then
        ok "pf 转发已加载并生效"
    elif [[ $rc -eq 1 ]]; then
        bad "pf 加载失败（sudo 未通过或 pfctl 报错）→ 手机 DNS 会全部超时"
        echo "         执行： sudo ./scripts/pf-install.sh"
    else
        bad "pf 已加载但局域网 53 仍不通 → 执行 sudo ./scripts/pf-install.sh 查看实测诊断"
    fi
fi

IP="$(lan_ip)"
echo ""
echo "========================================"
echo " 手机端要填的地址（IP 变了就必须改手机）"
echo "========================================"
echo "  局域网 IP        : ${IP:-(未取到)}"
echo "  DNS（手机填这个） : ${IP}   （标准 53 口，经 pf 转发到 AdGuardHome）"
echo "  本机调试 DNS     : 127.0.0.1:8053   （仅本机；别让手机填这个）"
echo "  HTTP 代理        : ${IP}:8082"
echo "  AdGuardHome Web  : http://localhost:3001"
echo "  mitmproxy Web    : http://localhost:8081"
echo ""
echo "  自检: ./scripts/doctor.sh    状态: ./scripts/status.sh    审计: python3 scripts/ad-audit.py 15"
echo "========================================"

if [[ $AG_READY -eq 0 || $MP_READY -eq 0 ]]; then
    exit 1
fi
