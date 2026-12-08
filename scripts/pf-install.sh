#!/usr/bin/env bash
# =============================================================================
# pf-install.sh —— 一次性把「53 -> 8053 端口转发」真正装进 macOS pf
#
# 为什么需要它（2026-12-08 定位到的真正根因）：
#   /etc/pf.conf 里从来没有 adguard 的引用。之前 pf-enable.sh 只做了
#   `pfctl -a adguard -f pf/adguard.anchor` —— 把规则塞进一个**没有被主规则集
#   引用**的 anchor。pf 的 anchor 只有在规则集里出现
#       rdr-anchor "adguard" / anchor "adguard"
#   才会被评估，否则规则等于凭空丢弃：
#   命令返回成功、`pfctl -s anchors` 也可能看得到，但 53 端口一次都不转发。
#   表现 = "pf 已加载但局域网 53 仍不通"。
#
# 本脚本做的事（幂等，可反复执行）：
#   1. 把 anchor 内容安装到 /etc/pf.anchors/adguard（root 所有，开机可读）
#   2. 在 /etc/pf.conf 追加 adguard 引用段（带标记，重复执行不会叠加）
#   3. pfctl -n -f 语法自检 → pfctl -f 全量重载 → pfctl -e 启用
#   4. 用局域网 IP 实测 53 端口是否真的转发成功
#
# 用法：
#   sudo ./scripts/pf-install.sh          # 安装/更新
#   sudo ./scripts/pf-install.sh --remove # 移除（还原 pf.conf）
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_ANCHOR="$PROJECT_DIR/pf/adguard.anchor"
DST_ANCHOR="/etc/pf.anchors/adguard"
PF_CONF="/etc/pf.conf"
BEGIN_MARK="# >>> adguard-dns (53 -> 8053) >>>"
END_MARK="# <<< adguard-dns <<<"

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; NC=$'\033[0m'
ok()   { echo "  ${GRN}[OK]${NC}   $*"; }
bad()  { echo "  ${RED}[FAIL]${NC} $*"; }
warn() { echo "  ${YEL}[WARN]${NC} $*"; }
die()  { bad "$*"; exit 1; }

[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "需要 root：sudo $0"

if [[ "${1:-}" == "--remove" ]]; then
    if grep -qF "$BEGIN_MARK" "$PF_CONF"; then
        cp "$PF_CONF" "$PF_CONF.adguard.bak.$(date +%s)"
        awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
            index($0,b){skip=1} !skip{print} index($0,e){skip=0}
        ' "$PF_CONF" >"$PF_CONF.tmp" && cat "$PF_CONF.tmp" >"$PF_CONF"
        rm -f "$PF_CONF.tmp"
    fi
    rm -f "$DST_ANCHOR"
    launchctl bootout system/com.51pwn.adguard.pf >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/com.51pwn.adguard.pf.plist
    pfctl -f "$PF_CONF" 2>/dev/null
    ok "已移除 adguard 端口转发配置（含开机自启）"
    exit 0
fi

echo "=========================================="
echo " 安装 pf 端口转发：局域网 53 -> AdGuardHome 8053"
echo "=========================================="

# --- 0. 前置检查 -----------------------------------------------------------
[[ -f "$SRC_ANCHOR" ]] || die "anchor 源文件不存在：$SRC_ANCHOR"
if ! dig +short +time=2 +tries=1 @127.0.0.1 -p 8053 p11.douyinpic.com A >/dev/null 2>&1; then
    warn "127.0.0.1:8053 无应答 —— AdGuardHome 可能没起，先 docker compose up -d"
fi

# --- 1. 安装 anchor 文件（基础转发 + 可选"强制 DNS"规则）-------------------
install -d -m 755 -o root -g wheel /etc/pf.anchors
TMP_ANCHOR="$(mktemp /tmp/adguard-anchor.XXXXXX)"
cat "$SRC_ANCHOR" >"$TMP_ANCHOR"

# 设备级"强制 DNS"：有些设备（尤其 iOS）改了 DNS 设置后并不会立刻生效，
# 或干脆被加密 DNS 接管，导致查询根本不发到本机。
# pf-hijack-dns.sh 会把要强制的设备 IP 写进 .state/hijack-ips，
# 这里把它们发往任意 DNS 服务器的 53 查询统统掰到 AdGuardHome。
HIJACK_FILE="$PROJECT_DIR/.state/hijack-ips"
if [[ -f "$HIJACK_FILE" ]]; then
    HIJACK_IPS="$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "$HIJACK_FILE" | tr '\n' ' ')"
    if [[ -n "${HIJACK_IPS// /}" ]]; then
        {
            echo ""
            echo "# >>> 强制 DNS（由 scripts/pf-hijack-dns.sh 生成，勿手改）>>>"
            for ip in $HIJACK_IPS; do
                echo "rdr pass on en0 inet proto udp from $ip to any port 53 -> (en0) port 8053"
                echo "rdr pass on en0 inet proto tcp from $ip to any port 53 -> (en0) port 8053"
            done
            echo "# <<< 强制 DNS <<<"
        } >>"$TMP_ANCHOR"
        ok "已追加强制 DNS 规则：$HIJACK_IPS"
    fi
fi

install -m 644 -o root -g wheel "$TMP_ANCHOR" "$DST_ANCHOR"
rm -f "$TMP_ANCHOR"
ok "anchor 已安装：$DST_ANCHOR"

# --- 2. 写入 /etc/pf.conf 引用（幂等 + 自愈）--------------------------------
# 思路：先把已有的标记块整段删掉（不管它在上次被插到哪儿），再按正确位置插一次。
# 这样无论之前是"追加在末尾（顺序非法）"还是"插错段"，重跑一次就恢复正常。
cp "$PF_CONF" "$PF_CONF.adguard.bak.$(date +%s)" 2>/dev/null || true

if grep -qF "$BEGIN_MARK" "$PF_CONF"; then
    awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
        index($0,b){skip=1}
        !skip{print}
        index($0,e){skip=0}
    ' "$PF_CONF" >"$PF_CONF.tmp" && cat "$PF_CONF.tmp" >"$PF_CONF"
    rm -f "$PF_CONF.tmp"
    ok "已清除旧的 adguard 引用段（准备按正确位置重插）"
fi
if true; then
    # ⚠️ 顺序要求：options → normalization(scrub) → queueing(dummynet)
    #            → translation(nat/rdr) → filtering(anchor/pass/block)
    # rdr-anchor 属于 translation 段，必须插在第一个 filtering 级 `anchor "..."` 之前。
    # 直接 append 到末尾会报：
    #   "Rules must be in order: options, normalization, queueing, translation, filtering"
    BLOCK_FILE="$(mktemp)"
    {
        echo "$BEGIN_MARK"
        echo "# 由 AdGuardHome 项目 scripts/pf-install.sh 生成，勿手工删改"
        echo "rdr-anchor \"adguard\""
        echo "anchor \"adguard\""
        echo "load anchor \"adguard\" from \"$DST_ANCHOR\""
        echo "$END_MARK"
    } >"$BLOCK_FILE"

    if ! grep -qE '^[[:space:]]*anchor[[:space:]]+"' "$PF_CONF"; then
        # 没有 filtering 锚点（极少数情况）→ 直接追加
        cat "$BLOCK_FILE" >>"$PF_CONF"
    else
        # 插到第一处 filtering 级 anchor 之前
        awk -v blk="$BLOCK_FILE" '
            !done && /^[[:space:]]*anchor[[:space:]]+"/ {
                while ((getline line < blk) > 0) print line
                close(blk); done=1
            }
            { print }
        ' "$PF_CONF" >"$PF_CONF.tmp" && cat "$PF_CONF.tmp" >"$PF_CONF"
        rm -f "$PF_CONF.tmp"
    fi
    rm -f "$BLOCK_FILE"
    ok "/etc/pf.conf 已插入 adguard 引用段（位于 filtering 段之前，原文件已备份）"
fi

# --- 3. 语法自检 + 重载 ----------------------------------------------------
if ! pfctl -n -f "$PF_CONF" 2>/tmp/pf-syntax.err; then
    bad "pf.conf 语法检查失败，已中止（未改动运行中的 pf）"
    sed -n '1,20p' /tmp/pf-syntax.err
    exit 1
fi
ok "pf.conf 语法检查通过"

pfctl -f "$PF_CONF" 2>/tmp/pf-load.err || { bad "pfctl -f 失败"; sed -n '1,20p' /tmp/pf-load.err; exit 1; }
ok "pf 规则已重载（含 adguard anchor）"

pfctl -e >/dev/null 2>&1
if pfctl -s info 2>/dev/null | grep -qi "Status: Enabled"; then
    ok "pf 已启用"
else
    warn "pfctl -e 未生效，尝试再启用一次"
    pfctl -e 2>&1 | head -3
fi

# --- 3.5 开机自启（关键）---------------------------------------------------
# macOS 重启后 pf 默认是 **Disabled**（/etc/pf.conf 注释里明说：
# "PF will not be automatically enabled"）。pf.conf 会自动加载，但规则不生效。
# 所以必须有个 LaunchDaemon 在开机时执行 pfctl -e。
PLIST="/Library/LaunchDaemons/com.51pwn.adguard.pf.plist"
cat >"$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.51pwn.adguard.pf</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>/sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1; /sbin/pfctl -e >/dev/null 2>&1</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>LaunchOnlyOnce</key><true/>
</dict>
</plist>
PLISTEOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
launchctl bootout system/com.51pwn.adguard.pf >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST" >/dev/null 2>&1 || warn "LaunchDaemon 加载失败（不影响当前运行，重启后需手动 sudo $0）"
ok "开机自启已安装：$PLIST"

# --- 4. 实测 ---------------------------------------------------------------
IP=""
for ifc in en0 en1 en2; do
    IP="$(ipconfig getifaddr "$ifc" 2>/dev/null || true)"
    [[ -n "$IP" ]] && break
done

echo ""
echo "--- pf 运行状态 ---"
pfctl -s info 2>/dev/null | grep -Ei "Status|References|State Table" | sed 's/^/  /'

echo ""
echo "--- 规则检查（anchor: adguard / nat 表）---"
# 注意：rdr 属于 translation 规则，要用 -s nat 查，用 -s rules 查不到（曾误报"没有规则"）
if ! pfctl -a adguard -s nat 2>/dev/null | grep -q "8053"; then
    warn "anchor 里没有 rdr 规则（检查 ${DST_ANCHOR}）"
else
    pfctl -a adguard -s nat 2>/dev/null | sed 's/^/  /'
fi

if [[ -n "$IP" ]]; then
    echo ""
    echo "--- 实测 $IP:53 ---"
    A="$(dig +short +time=3 +tries=1 @"$IP" -p 53 p11.douyinpic.com A 2>/dev/null | grep -E '^[0-9]+\.' | head -1)"
    B="$(dig +short +time=3 +tries=1 @"$IP" -p 53 p3-ad-sign.byteimg.com A 2>/dev/null | head -1)"
    if [[ -n "$A" ]]; then
        ok "内容域名可解析：p11.douyinpic.com -> $A"
    else
        bad "$IP:53 仍不通（手机上 DNS 会超时）"
    fi
    if [[ "$B" == "0.0.0.0" ]]; then
        ok "广告域名已沉洞：p3-ad-sign.byteimg.com -> 0.0.0.0（证明流量确实到了 AdGuard）"
    else
        warn "广告域名返回 '${B:-空}'，没走到 AdGuard（可能本机 DNS 缓存/上游异常）"
    fi
fi

echo ""
echo "=========================================="
echo " 完成。手机端：Wi-Fi -> DNS 手动 -> ${IP:-<局域网IP>}"
echo " 注意：/etc/pf.conf 已持久化，重启后 pf 会自动加载，无需再跑"
echo " 移除： sudo $0 --remove"
echo "=========================================="
