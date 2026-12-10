#!/usr/bin/env bash
# =============================================================================
# 公共函数：被 start.sh / stop.sh / status.sh / doctor.sh 复用
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
export PROJECT_DIR
export ANCHOR_FILE="$PROJECT_DIR/pf/adguard.anchor"
export ANCHOR_NAME="adguard"

# 当前局域网 IP（Wi-Fi 优先，其次有线）
lan_ip() {
    local ip
    for ifc in en0 en1 en2; do
        ip="$(ipconfig getifaddr "$ifc" 2>/dev/null || true)"
        if [[ -n "$ip" ]]; then
            echo "$ip"
            return 0
        fi
    done
    # 兜底：默认路由所在网卡的 IP
    local ifc
    ifc="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
    [[ -n "$ifc" ]] && ipconfig getifaddr "$ifc" 2>/dev/null
}

# 端口是否被监听（TCP 或 UDP）
port_listening() {
    local port="$1"
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1 || \
    lsof -nP -iUDP:"$port" >/dev/null 2>&1
}

# AdGuardHome DNS 是否应答（含广告域名沉洞检查）
dns_ok() {
    local host_port="${1:-127.0.0.1}"
    local port="${2:-8053}"
    dig +short +time=2 +tries=1 @"$host_port" -p "$port" p11.douyinpic.com A 2>/dev/null | grep -qE '^[0-9]+\.'
}

dns_block_ok() {
    local host_port="${1:-127.0.0.1}"
    local port="${2:-8053}"
    dig +short +time=2 +tries=1 @"$host_port" -p "$port" p3-ad-sign.byteimg.com A 2>/dev/null | grep -q '0\.0\.0\.0'
}

# 代理是否可用
# 注意: -q/--disable 必须加 —— 本机 ~/.curlrc 里有 verbose/progress-bar，
#       会把这些探测输出刷满日志，干扰判断。
proxy_ok() {
    local host="${1:-127.0.0.1}" port="${2:-8082}"
    curl -q -m 6 -s -o /dev/null -x "http://$host:$port" http://www.apple.com/
}

# sudo 是否免密（用于判断能否自动加载 pf）
sudo_ready() {
    sudo -n true 2>/dev/null
}

# 加载 pf 锚点（53 -> 8053）
#
# 2026-12-08 修正：旧版只 `pfctl -a adguard -f`，但 /etc/pf.conf 里没有
# `rdr-anchor "adguard"` 引用，规则是死规则 —— 命令返回成功、53 却永不转发。
# 现在先检查引用是否存在，不存在就直接返回 2 并提示装 pf-install.sh。
PF_CONF_PATH="${PF_CONF_PATH:-/etc/pf.conf}"

pf_referenced() {
    [[ -r "$PF_CONF_PATH" ]] || return 1
    grep -qE '^[[:space:]]*rdr-anchor[[:space:]]+"adguard"' "$PF_CONF_PATH"
}

pf_load() {
    if ! pf_referenced; then
        return 2
    fi
    sudo pfctl -f "$PF_CONF_PATH" >/dev/null 2>&1 || \
        sudo pfctl -a "$ANCHOR_NAME" -f "$ANCHOR_FILE" >/dev/null 2>&1 || return 1
    sudo pfctl -e >/dev/null 2>&1 || true
    return 0
}

pf_unload() {
    sudo pfctl -a "$ANCHOR_NAME" -f /dev/null >/dev/null 2>&1 || true
}

# 局域网 53 是否已转发到 AdGuard
pf_live() {
    local ip; ip="$(lan_ip)"
    [[ -n "$ip" ]] || return 1
    dig +short +time=2 +tries=1 @"$ip" -p 53 p11.douyinpic.com A 2>/dev/null | grep -qE '^[0-9]+\.'
}

ok()   { printf '  [OK]   %s\n' "$*"; }
bad()  { printf '  [FAIL] %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*"; }
