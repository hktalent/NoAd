#!/usr/bin/env bash
# =============================================================================
# watchdog.sh —— AdGuardHome / mitmproxy 自动复活（每 60 秒由 launchd 调用）
#
# 为什么需要它：
#   2026-11-14 实测发现 AdGuardHome 因为容器 IP 冲突（mitmproxy 抢了 172.20.0.2）
#   启动失败，静默退出，而 `restart: unless-stopped` 对"创建阶段就失败"无效，
#   于是 DNS 层整整消失了 6 小时 —— 表现就是"广告又开始时不时出来"。
#   容器 Up 不代表 DNS 可用，所以这里直接探测 **DNS 是否真的在沉洞广告域名**。
#
# 判定：
#   - 探测 p3-ad-sign.byteimg.com 必须返回 0.0.0.0
#   - 探测 p11.douyinpic.com 必须有真实 IP（证明上游可用、没把内容一起封死）
#   任一不满足即判定异常，连续 2 次异常才重启（避免误杀）。
#
# 手动安装： ./scripts/watchdog-install.sh
# 手动执行： ./scripts/watchdog.sh
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
export PATH="/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

LOG="$PROJECT_DIR/.state/watchdog.log"
STATE="$PROJECT_DIR/.state/watchdog.fail"
DOCKER="$(command -v docker || echo /usr/local/bin/docker)"
AD_PORT=8053

mkdir -p "$PROJECT_DIR/.state"

log() { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG"; }

# 单行日志防膨胀：超过 512KB 砍一半
if [[ -f "$LOG" ]] && [[ $(wc -c <"$LOG") -gt 524288 ]]; then
    tail -n 2000 "$LOG" >"$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

dns_blocked() {
    dig +short +time=2 +tries=1 @127.0.0.1 -p "$AD_PORT" p3-ad-sign.byteimg.com A 2>/dev/null | grep -q '0\.0\.0\.0'
}

dns_upstream_ok() {
    dig +short +time=2 +tries=1 @127.0.0.1 -p "$AD_PORT" p11.douyinpic.com A 2>/dev/null | grep -qE '^[0-9]+\.'
}

proxy_up() {
    "$DOCKER" ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q '^mitmproxy Up'
}

ag_up() {
    "$DOCKER" ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q '^adguardhome Up'
}

FAILS=0
[[ -f "$STATE" ]] && FAILS=$(cat "$STATE" 2>/dev/null || echo 0)

healthy=1
if ! ag_up; then
    log "WARN adguardhome 未运行"
    healthy=0
elif ! dns_blocked; then
    log "WARN DNS 未沉洞广告域名（AdGuard 可能没 ready 或规则失效）"
    healthy=0
elif ! dns_upstream_ok; then
    log "WARN DNS 上游异常（内容域名解析不出来，检查网络/上游 DNS）"
    healthy=0
fi

if ! proxy_up; then
    log "WARN mitmproxy 未运行（手机代理会全断）"
    healthy=0
fi

if [[ $healthy -eq 1 ]]; then
    date +%s >"$PROJECT_DIR/.state/watchdog.last_ok"
    # 心跳：最多每小时写一行，证明守护进程还活着（否则日志一直是空的会让人以为没装成功）
    last_run=$(stat -f %m "$LOG" 2>/dev/null || echo 0)
    if [[ ! -f "$LOG" ]] || [[ $(( $(date +%s) - last_run )) -gt 3600 ]]; then
        log "OK 心跳正常（容器在跑，广告域名已沉洞）"
    fi
    [[ $FAILS -ne 0 ]] && log "OK 恢复正常（此前连续失败 $FAILS 次）"
    echo 0 >"$STATE"
    exit 0
fi

FAILS=$((FAILS + 1))
echo "$FAILS" >"$STATE"
log "本次异常，连续第 $FAILS 次"

if [[ $FAILS -lt 2 ]]; then
    exit 0
fi

log "连续 2 次异常 → 重启容器栈"
cd "$PROJECT_DIR" || exit 1
"$DOCKER" compose up -d --force-recreate >>"$LOG" 2>&1
sleep 8
if ag_up && dns_blocked; then
    log "OK 重启后 DNS 已恢复（广告域名重新沉洞）"
    echo 0 >"$STATE"
else
    log "ERROR 重启后仍异常，请人工介入： docker compose logs adguardhome"
fi
