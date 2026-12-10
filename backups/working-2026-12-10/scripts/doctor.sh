#!/usr/bin/env bash
# =============================================================================
# doctor.sh —— 一键体检：定位"服务起来了但其实不可用"的真实原因
#
# 用法: ./scripts/doctor.sh
# 退出码: 0 全部正常；1 有阻塞项
# =============================================================================
set -uo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

cd "$PROJECT_DIR"
FAILS=0
fail() { bad "$*"; FAILS=$((FAILS+1)); }

STATE_DIR="$PROJECT_DIR/.state"
LAST_IP_FILE="$STATE_DIR/lan-ip"
mkdir -p "$STATE_DIR"

echo "========================================"
echo " 体检报告 $(date '+%Y-%m-%d %H:%M:%S')"
echo " 项目: $PROJECT_DIR"
echo "========================================"

echo ""
echo "--- 1. Docker / 容器 ---"
if docker info >/dev/null 2>&1; then
    ok "Docker daemon 正常"
    docker compose ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null | sed 's/^/         /'
    for svc in adguardhome mitmproxy; do
        st="$(docker compose ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk -v s="$svc" '$1==s{print $2}')"
        if [[ "$st" == "running" ]]; then ok "$svc 运行中"; else fail "$svc 状态异常: ${st:-未创建}"; fi
    done
else
    fail "Docker daemon 未运行（Docker Desktop 没启动）"
fi

echo ""
echo "--- 2. 宿主端口监听 ---"
for p in 8053 3001 8082 8081; do
    if port_listening "$p"; then ok "端口 $p 监听中"; else fail "端口 $p 未监听（容器没起来或映射失败）"; fi
done

echo ""
echo "--- 3. AdGuardHome 功能 ---"
if dns_ok 127.0.0.1 8053; then ok "DNS 8053 正常解析"; else fail "DNS 8053 无法解析（AdGuardHome 核心不可用）"; fi
if dns_block_ok 127.0.0.1 8053; then ok "广告域名已沉洞(0.0.0.0)"; else fail "广告域名未被拦截（过滤规则/过滤器没生效）"; fi
code="$(curl -q -m 4 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3001/ 2>/dev/null)"
if [[ "$code" == "200" || "$code" == "302" ]]; then ok "Web UI 3001 可访问(http=$code)"; else fail "Web UI 3001 异常(http=${code:-000})"; fi

echo ""
echo "--- 3b. 播放关键域名（被误封会一直转圈）---"
PLAY_CRITICAL="frontier100-toutiao-lf.fqnovel.com gecko5-lq.zijieapi.com tnc0-aliec2.zijieapi.com i-lq.snssdk.com api5-normal-lq.fqnovel.com p11.douyinpic.com"
PLAY_BAD=0
for h in $PLAY_CRITICAL; do
    if dig +short +time=2 +tries=1 @127.0.0.1 -p 8053 "$h" A 2>/dev/null | grep -q '0\.0\.0\.0'; then
        fail "播放关键域名被拦截: ${h}（转圈原因，python3 scripts/policy.py stable 可放行）"
        PLAY_BAD=1
    fi
done
[[ $PLAY_BAD -eq 0 ]] && ok "播放关键域名均可解析"
echo "         当前规则策略: $(python3 "$PROJECT_DIR/scripts/policy.py" status 2>/dev/null | sed 's/.*当前策略: //')"

echo ""
echo "--- 4. mitmproxy 功能 ---"
if proxy_ok 127.0.0.1 8082; then ok "HTTP 代理 8082 可出网"; else fail "代理 8082 无法出网（看 docker compose logs mitmproxy）"; fi
code="$(curl -q -m 4 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/ 2>/dev/null)"
if [[ "$code" == "200" ]]; then ok "mitmweb 8081 可访问"; else warn "mitmweb 8081 返回 http=${code:-000}（需要登录属正常）"; fi

echo ""
echo "--- 5. 手机路径：局域网 53 端口转发 ---"
IP="$(lan_ip)"
if [[ -z "$IP" ]]; then
    fail "取不到局域网 IP（en0/en1 都没地址）"
else
    ok "局域网 IP = $IP"
    if pf_live; then
        ok "packet filter 转发生效：$IP:53 -> 8053"
    elif ! pf_referenced; then
        fail "/etc/pf.conf 未引用 adguard anchor —— 规则是死的，53 永不转发"
        echo "         这是 2026-12-08 定位到的真正根因；修复："
        echo "           sudo $PROJECT_DIR/scripts/pf-install.sh"
    elif sudo_ready; then
        warn "pf 锚点未生效，尝试自动加载 ..."
        if pf_load && pf_live; then
            ok "已自动加载并生效"
        else
            fail "pf 加载失败，手机 DNS($IP:53) 会全部超时"
            echo "         诊断： sudo $PROJECT_DIR/scripts/pf-install.sh"
        fi
    else
        fail "pf 未生效且无免密 sudo —— 手机把 DNS 指向 $IP 时会全部超时"
        echo "         修复： sudo $PROJECT_DIR/scripts/pf-install.sh"
    fi
    # 8053 是给本机调试用的（127.0.0.1:8053）。从局域网 IP 访问 8053 在部分 macOS
    # 版本上会被 docker-proxy 的 IPv6 通配监听吃掉（TCP 能建连但不回包），
    # 这**不影响手机**——手机走的是标准 53 端口转发。所以这里降级为提示，不算阻塞。
    if dns_ok 127.0.0.1 8053; then
        ok "本机 127.0.0.1:8053 可直连（调试/容器用）"
    else
        fail "127.0.0.1:8053 不通（AdGuardHome 没起或端口没发布）"
    fi
    if ! dns_ok "$IP" 8053; then
        warn "$IP:8053 直连不通（docker-proxy 对非 53 端口的已知限制）；手机请用 53 口，不受影响"
    fi
fi

echo ""
echo "--- 6. Mac 局域网 IP 是否漂移（手机配置会失效）---"
if [[ -n "$IP" ]]; then
    if [[ -f "$LAST_IP_FILE" ]]; then
        prev="$(cat "$LAST_IP_FILE")"
        if [[ "$prev" != "$IP" ]]; then
            warn "IP 变了：上次 ${prev} → 现在 ${IP}，手机里的 DNS/代理必须同步改"
            FAILS=$((FAILS+1))
        else
            ok "IP 未变化($IP)"
        fi
    else
        warn "首次记录 IP=$IP"
    fi
    echo "$IP" > "$LAST_IP_FILE"
fi

echo ""
echo "--- 7. 运行数据新鲜度 ---"
for f in "adguard/work/data/querylog.json:DNS查询日志" "mitmproxy/certs/diag.log:代理连接日志" "mitmproxy/certs/pinned-hosts.txt:证书固定名单"; do
    path="${f%%:*}"; label="${f##*:}"
    if [[ -f "$path" ]]; then
        age=$(( $(date +%s) - $(stat -f %m "$path") ))
        if [[ $age -lt 3600 ]]; then ok "$label 最近更新 $((age/60)) 分钟前"; else warn "$label 已 $((age/60)) 分钟未更新（App 没走本机？）"; fi
    else
        warn "$label 不存在: $path"
    fi
done
if [[ -f mitmproxy/certs/pinned-hosts.txt ]]; then
    echo "         证书固定域名: $(grep -vc '^#' mitmproxy/certs/pinned-hosts.txt) 个"
fi

echo ""
echo "========================================"
if [[ $FAILS -eq 0 ]]; then
    echo " 结论: 全部正常"
else
    echo " 结论: $FAILS 项阻塞，见上面 [FAIL] 行"
fi
echo "========================================"
[[ $FAILS -eq 0 ]] || exit 1
