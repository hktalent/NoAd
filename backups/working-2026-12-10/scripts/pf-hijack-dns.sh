#!/usr/bin/env bash
# =============================================================================
# 强制指定设备走 AdGuardHome 做 DNS（不管它自己配的是谁）
#
# 解决什么问题：
#   iPhone 在 "Wi-Fi -> 配置 DNS -> 手动" 里填了 Mac 的 IP 之后，
#   有时并不会真的生效（DHCP 缓存、私有中继、切网后回退），
#   于是查询根本没发到 Mac —— AdGuardHome 日志里一条都没有，
#   广告照旧、也没法判断到底哪一层坏了。
#
#   本脚本用 pf 把该设备发往"任意 DNS 服务器"的 53 端口查询统统重定向到
#   AdGuardHome，绕过设备侧的配置问题。
#
# 用法：
#   sudo ./scripts/pf-hijack-dns.sh auto            # 自动识别手机（按 8082 代理连接）
#   sudo ./scripts/pf-hijack-dns.sh 192.168.0.133   # 指定设备
#   sudo ./scripts/pf-hijack-dns.sh --list
#   sudo ./scripts/pf-hijack-dns.sh --remove        # 取消强制
#
# 注意：
#   - 只影响列表里的设备，其它设备/本机不受影响
#   - 只拦明文 DNS(53)。若设备开了 iCloud 私人中继 / 加密 DNS(DoH/DoT)，
#     这部分流量拦不住，需要在设备上关掉"私人中继"和已安装的 DNS 描述文件
#   - 设备 IP 变了要重新跑一次（或传 auto）
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
STATE_DIR="$PROJECT_DIR/.state"
HIJACK_FILE="$STATE_DIR/hijack-ips"
PF_INSTALL="$SCRIPT_DIR/pf-install.sh"

RED=$'\033[31m'; GRN=$'\033[32m'; YLW=$'\033[33m'; NC=$'\033[0m'
ok()   { echo "  ${GRN}[OK]${NC}   $*"; }
warn() { echo "  ${YLW}[WARN]${NC} $*"; }
die()  { echo "  ${RED}[FAIL]${NC} $*"; exit 1; }

[[ $EUID -eq 0 ]] || die "需要 root：sudo $0 $*"

mkdir -p "$STATE_DIR"
touch "$HIJACK_FILE"

case "${1:---list}" in
    --list)
        echo "当前强制走 AdGuard 的设备："
        if grep -qE '^[0-9]+\.' "$HIJACK_FILE" 2>/dev/null; then
            grep -E '^[0-9]+\.' "$HIJACK_FILE" | sed 's/^/  - /'
        else
            echo "  （空）"
        fi
        exit 0
        ;;
    --remove)
        : >"$HIJACK_FILE"
        echo "已清空强制列表，重新安装 pf 规则 ..."
        "$PF_INSTALL" | sed 's/^/  /'
        ok "已取消强制 DNS"
        exit 0
        ;;
    auto)
        # 通过"谁在连 8082 代理"来认出手机（手机上配了 HTTP 代理就一定有连接）
        IP="$(lsof -nP -iTCP:8082 2>/dev/null \
              | awk '/ESTABLISHED/ {split($9,a,"->"); split(a[2],b,":"); print b[1]}' \
              | grep -E '^[0-9]+\.' | grep -v '^127\.' | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')"
        if [[ -z "${IP:-}" ]]; then
            die "没找到连 8082 代理的设备。请在手机上先打开一次网页，或直接指定 IP：sudo $0 192.168.x.x"
        fi
        ok "识别到设备：$IP"
        ;;
    *)
        IP="$1"
        [[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "不是合法 IPv4：$IP"
        ;;
esac

grep -qxF "$IP" "$HIJACK_FILE" || echo "$IP" >>"$HIJACK_FILE"
ok "已加入强制列表：$IP"

echo "重新安装 pf 规则 ..."
"$PF_INSTALL" | sed 's/^/  /'

echo ""
echo "验证：$IP 现在发往任意 DNS 服务器的 53 查询都会被掰到 AdGuardHome"
echo "  在手机浏览器随便开个网页，然后看："
echo "    ./scripts/status.sh"
echo "  查询日志里应立刻出现该设备的请求。"
