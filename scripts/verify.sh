#!/usr/bin/env bash
# =============================================================================
# verify.sh —— 一条命令回答"现在到底拦没拦住"
#
# 设计原则：不看容器状态，只看**实际效果**。
#   容器 Up ≠ DNS 在拦截 ≠ 手机流量走了这套东西。
#
# 用法： ./scripts/verify.sh
# 退出码： 0 = 拦截链路正常；1 = 有问题（会打印原因与修复命令）
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
export PATH="/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/sbin:/usr/sbin"
cd "$PROJECT_DIR" || exit 1

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; DIM=$'\033[2m'; NC=$'\033[0m'
FAIL=0

ok()   { echo "  ${GRN}✔${NC} $*"; }
bad()  { echo "  ${RED}✘${NC} $*"; FAIL=1; }
warn() { echo "  ${YEL}!${NC} $*"; }

echo "=========================================="
echo " 红果短剧广告拦截 · 实际效果自检"
echo " $(date '+%Y-%m-%d %H:%M:%S')"
echo "=========================================="

echo ""
echo "[1/6] 容器"
for c in adguardhome mitmproxy; do
    st=$(docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | awk -v c="$c" '$1==c{print $2" "$3" "$4}')
    if [[ -n "$st" ]]; then ok "$c: $st"; else bad "$c 未运行 → docker compose up -d"; fi
done

echo ""
echo "[2/6] DNS 层：广告专属域名是否沉洞（返回 0.0.0.0）"
AD_HOSTS=(
    ads3-normal-lq.zijieapi.com
    ads5-normal-lq.zijieapi.com
    p3-ad-sign.byteimg.com
    p9-ad-sign.byteimg.com
    p3-item.ecombdimg.com
    p3-aio.ecombdimg.com
    mon11-misc-lq.fqnovel.com
    pgltt.pangolin-sdk-toutiao.com
)
for h in "${AD_HOSTS[@]}"; do
    r=$(dig +short +time=2 +tries=1 @127.0.0.1 -p 8053 "$h" A 2>/dev/null | head -1)
    if [[ "$r" == "0.0.0.0" ]]; then ok "$h → 0.0.0.0"; else bad "$h → ${r:-超时}（规则缺失或 AdGuard 没 working）"; fi
done

echo ""
echo "[3/6] DNS 层：内容域名必须正常（不能误杀）"
SAFE_HOSTS=(
    api5-normal-lq.fqnovel.com
    p11.douyinpic.com
    p3-novel-sign.byteimg.com
    lf3-reading.fqnovelpic.com
    frontier100-toutiao-lq.fqnovel.com
)
for h in "${SAFE_HOSTS[@]}"; do
    r=$(dig +short +time=2 +tries=1 @127.0.0.1 -p 8053 "$h" A 2>/dev/null | grep -E '^[0-9]+\.' | head -1)
    if [[ -n "$r" ]]; then ok "$h → $r"; else bad "$h 解析失败 → 视频会转圈，检查上游 DNS / 白名单"; fi
done

echo ""
echo "[4/6] 代理层：CONNECT 阶段是否直接拒绝广告域名"
conn=$(curl -q -m 8 -s -o /dev/null -w '%{http_connect}' -x http://127.0.0.1:8082 \
      https://p3-ad-sign.byteimg.com/ 2>/dev/null || true)
if [[ "$conn" == "403" ]]; then ok "广告域名 CONNECT → 403（代理层独立生效，不依赖 DNS）"; else warn "CONNECT 返回 ${conn:-无响应}（DNS 层若正常仍不影响）"; fi
out=$(curl -q -m 10 -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:8082 https://p11.douyinpic.com/ 2>/dev/null || true)
if [[ "$out" =~ ^[2-4] ]]; then ok "内容 CDN 经代理可达（${out}）"; else warn "内容 CDN 经代理异常（${out:-无响应}）"; fi

echo ""
echo "[5/6] pf 端口转发（手机裸 DNS 走 AdGuard 的前提，需 root）"
if sudo -n true 2>/dev/null; then
    if sudo pfctl -a adguard -s rules 2>/dev/null | grep -q 8053; then
        ok "pf anchor 已加载"
    else
        bad "pf 未加载 → ./scripts/pf-enable.sh（需输入密码）"
    fi
else
    if dig +short +time=2 +tries=1 @127.0.0.1 -p 53 p11.douyinpic.com A 2>/dev/null | grep -qE '^[0-9]+\.'; then
        warn "本机 53 有响应，但无 sudo 无法确认是否走 AdGuard"
    else
        warn "无 sudo 权限，无法检查；若不是你自己在用，手机裸 DNS 不会经过 AdGuard"
    fi
fi

echo ""
echo "[6/6] 手机是否真的在这套链路里（看 DNS 日志的客户端 IP）"
python3 - <<'PY'
import json, collections, pathlib, time, datetime
p = pathlib.Path("adguard/work/data/querylog.json")
if not p.exists():
    print("  ! 还没有查询日志（AdGuard 刚启动或未写入）")
    raise SystemExit(0)
rows=[]
with p.open(encoding="utf-8") as f:
    for line in f:
        try: rows.append(json.loads(line))
        except: pass
tail=rows[-2000:]
clients=collections.Counter(r.get("IP") for r in tail)
cy=collections.Counter()
for r in tail:
    if r.get("QH","").endswith(("fqnovel.com","zijieapi.com","douyinpic.com","byteimg.com")):
        cy["blocked" if (r.get("Result") or {}).get("IsFiltered") else "passed"]+=1
print("  最近 2000 条 DNS 客户端:", dict(clients))
print("  字节系查询:", dict(cy))
lan=[c for c in clients if c and c.startswith("192.168.")]
if lan:
    print("  ✓ 有局域网设备（%s）直接用 AdGuard 做 DNS" % ",".join(lan))
else:
    print("  ! 只有容器在用 AdGuard：手机裸 DNS 没走这里（QUIC/HTTPDNS 会旁路，见 docs/analysis-2026-11-14.md）")
PY

echo ""
echo "=========================================="
if [[ $FAIL -eq 0 ]]; then
    echo " ${GRN}结论：拦截链路正常${NC}"
    echo " 若手机上仍偶发广告 → 属于 feed 同源下发（结构上限），见 docs/analysis-2026-11-14.md"
else
    echo " ${RED}结论：存在故障，按上面 ✘ 项修复${NC}"
    echo " 一键修： docker compose up -d --force-recreate && ./scripts/verify.sh"
fi
echo "=========================================="
exit $FAIL
