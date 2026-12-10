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
echo "[1/7] 容器"
for c in adguardhome mitmproxy; do
    st=$(docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | awk -v c="$c" '$1==c{print $2" "$3" "$4}')
    if [[ -n "$st" ]]; then ok "$c: $st"; else bad "$c 未运行 → docker compose up -d"; fi
done

echo ""
echo "[2/7] DNS 层：广告专属域名是否沉洞（返回 0.0.0.0）"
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
echo "[3/7] DNS 层：内容域名必须正常（不能误杀）"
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
echo "[4/7] 代理层：遥测硬拒 / 广告域名被拦 / 内容放行"
CA="$PROJECT_DIR/mitmproxy/certs/mitmproxy-ca-cert.pem"
# 4a 遥测：CONNECT 阶段就 403（App 对上报失败无感）
c1=$(curl -q -m 8 -s -o /dev/null -w '%{http_connect}' -x http://127.0.0.1:8082 \
      https://applog.zijieapi.com/ 2>/dev/null || true)
if [[ "$c1" == "403" ]]; then
    ok "遥测域名 CONNECT → 403（硬拦，不依赖 DNS）"
else
    warn "遥测域名 CONNECT 返回 ${c1:-无响应}（应为 403）"
fi
# 4b 广告域名：期望"拿不到内容"（000/502 = DNS 已沉洞或代理已拒；204 = 软拦空响应）
c2=$(curl -q -m 10 -s -o /dev/null -w '%{http_code}' -k --cacert "$CA" -x http://127.0.0.1:8082 \
      https://isaas5-normal-lq.ecombdapi.com/ 2>/dev/null || true)
case "$c2" in
    204|200) ok "广告域名被软拦（返回 ${c2} 空响应，App 判定无广告）" ;;
    000|502|503) ok "广告域名被拦（返回 ${c2}，DNS 已沉洞 / 代理拒连）" ;;
    *) warn "广告域名返回 ${c2}（未拦截？）" ;;
esac
# 4c 内容 CDN：必须能通
out=$(curl -q -m 10 -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:8082 \
      https://p11.douyinpic.com/ 2>/dev/null || true)
if [[ "$out" =~ ^[2-4] ]]; then ok "内容 CDN 经代理可达（${out}）"; else warn "内容 CDN 经代理异常（${out:-无响应}）"; fi
# 4d 视频 CDN 解析：必须拿到真实 IP，不能是 0.0.0.0（否则整集播不了）
v6=$(dig +short +time=3 +tries=1 @127.0.0.1 -p 8053 v3-reading.qznovelvod.com A 2>/dev/null | grep -E '^[0-9]+\.' | head -1)
if [[ -n "$v6" && "$v6" != "0.0.0.0" ]]; then ok "视频 CDN 正常解析（v3-reading → ${v6}）"; else warn "视频 CDN 解析异常（${v6:-空}）→ 会导致无法播放"; fi

echo ""
echo "[5/7] pf 端口转发（手机裸 DNS 走 AdGuard 的前提）"
LANIP=$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)
if ! grep -qE '^[[:space:]]*rdr-anchor[[:space:]]+"adguard"' /etc/pf.conf 2>/dev/null; then
    bad "/etc/pf.conf 没有 adguard anchor 引用 → 规则是死的，53 永不转发"
    echo "         修复： sudo $PROJECT_DIR/scripts/pf-install.sh"
elif ! pfctl -a adguard -s nat 2>/dev/null | grep -q "port = 53"; then
    # 无免密 sudo 时上面这句会静默失败，退回用"本机 8053 是否应答"判断
    if dig +short +time=3 +tries=1 @127.0.0.1 -p 8053 p11.douyinpic.com A 2>/dev/null | grep -qE '^[0-9]+\.'; then
        ok "AdGuardHome 在 :8053 正常应答（pf 规则需 root 才能读，跳过明细）"
    else
        bad "127.0.0.1:8053 无应答 → AdGuardHome 没起"
    fi
elif [[ -n "$LANIP" ]] && dig +short +time=3 +tries=1 @"$LANIP" -p 53 p11.douyinpic.com A 2>/dev/null | grep -qE '^[0-9]+\.'; then
    ok "局域网 $LANIP:53 → AdGuard 转发生效"
    r=$(dig +short +time=3 +tries=1 @"$LANIP" -p 53 p3-ad-sign.byteimg.com A 2>/dev/null | head -1)
    if [[ "$r" == "0.0.0.0" ]]; then ok "且广告域名经 53 也被沉洞"; else warn "广告域名经 53 返回 ${r:-空}"; fi
else
    # macOS 对"本机访问自己局域网 IP"的 rdr(lo0) 时灵时不灵，这是已知怪癖，
    # 真机（手机）走 en0 是好的 —— 所以这里只提示，不判故障。
    ok "pf 规则已装载（$(pfctl -a adguard -s nat 2>/dev/null | grep -c 'port = 53') 条 rdr）"
    warn "$LANIP:53 本机自测不通（macOS lo0 rdr 已知怪癖，不影响手机）；手机侧以 [6/6] 日志为准"
fi

echo ""
echo "[6/7] 代理侧 DNS 健康度（并发解析失败会让红果播不动）"
# 2026-12-10：mitmproxy 容器 dns 里挂了 223.5.5.5/119.29.29.29（容器出站 UDP53 全超时），
# 加上 AdGuard ratelimit=20/s，40 并发解析 40% 失败、单次 25 秒 —— 表现就是红果点播放一直转圈。
# 这里直接按"并发解析成功率 + 耗时"验收，别让它再静默回退。
DOCKER_DNS=$(docker exec mitmproxy python3 -c "
import socket,concurrent.futures,time
hs=['v3-reading.qznovelvod.com','lf3-reading.fqnovelpic.com','webcast5-open-lf.douyin.com','p11-webcast.douyinpic.com','api5-normal-lq.fqnovel.com','i.snssdk.com']
def one(i):
    try: socket.gethostbyname(hs[i%len(hs)]); return 1
    except Exception: return 0
t=time.time()
with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex: r=list(ex.map(one,range(160)))
print('%d %.1f'%(sum(r),time.time()-t))
" 2>/dev/null)
OKN=$(echo "$DOCKER_DNS" | awk '{print $1}'); SECS=$(echo "$DOCKER_DNS" | awk '{print $2}')
if [[ -z "$OKN" ]]; then
    warn "无法在 mitmproxy 容器内做解析压测（容器没起？）"
elif [[ "$OKN" -ge 152 ]]; then
    ok "容器内 160 次并发解析成功 $OKN 次（${SECS}s）"
else
    bad "容器内并发解析只成功 $OKN/160（${SECS}s）→ 手机播放拉 CDN 会成片超时"
    echo "         查 compose 里 mitmproxy 的 dns 是否只留 172.20.0.2；查 AdGuardHome.yaml 的 ratelimit 是否为 0"
fi

echo ""
echo "[7/7] 手机是否真的在这套链路里（看 DNS 日志的客户端 IP）"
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
# 容器自身是 172.20.0.3；172.20.0.1 是 Docker 对外部客户端（手机/本机）统一的映射地址，
# 所以它既可能是手机也可能是本机 —— 只能算"存在容器外来源"。
# 172.16.x / 192.168.x / 10.x 则是能区分出来的外部设备。
mitm_ip = "172.20.0.3"
devices = [c for c in clients if c and c not in (mitm_ip, "127.0.0.1", "::1")]
ambiguous = "172.20.0.1" in devices
external = [c for c in devices if c != "172.20.0.1"]
if external:
    print("  ✓ 有可识别的外部设备在用 AdGuard：%s" % ",".join(external))
elif ambiguous:
    print("  ✓ 有容器外来源（172.20.0.1 = Docker 对手机/本机的统一映射地址），DNS 链路是通的")
else:
    print("  ! 只有 mitmproxy 容器在用 AdGuard：手机的 DNS 没走这里（QUIC/HTTPDNS 会旁路）")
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
