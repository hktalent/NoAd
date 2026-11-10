#!/usr/bin/env python3
"""
ad-audit.py —— 红果短剧「广告到底拦没拦住」审计工具

用法：
    python3 scripts/ad-audit.py            # 看最近 15 分钟
    python3 scripts/ad-audit.py 60         # 看最近 60 分钟

它做三件事：
    1. 读取 AdGuardHome 查询日志（adguard/work/data/querylog.json*），
       统计最近 N 分钟内「广告类域名」的解析次数，并区分 已拦截 / 放行；
    2. 读取 mitmproxy 的连接日志（mitmproxy/certs/diag.log），
       统计手机实际连了哪些域名（CONNECT）；
    3. 把「被放行的广告域名」单独列出来 —— 这些就是你看到广告时的漏网通道。

判读方法：
    * 看到广告的那一刻跑一次，若列表里出现大量「放行」的 ads*/广告域名，
      说明该域名没进黑名单，补进 AdGuardHome 用户规则即可；
    * 如果放行的全是内容域名（p3-novel / douyinvod / douyinpic / api5-normal-*），
      说明广告是和正常内容同一条链路下发的（服务端内嵌广告），DNS 层无能为力。
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUERYLOG_DIR = ROOT / "adguard" / "work" / "data"
DIAG_LOG = ROOT / "mitmproxy" / "certs" / "diag.log"
PINNED_FILE = ROOT / "mitmproxy" / "certs" / "pinned-hosts.txt"

# 判定"广告/统计类"域名的关键词（保守：只用来分类展示，不影响拦截）
AD_KEYWORDS = (
    "ad-", "-ad", "ads", "advert", "pangolin", "pgl", "csj", "gromore",
    "ecombd", "bdurl", "dig.", "applog", "mon11", "mon3", "mon.", "log",
    "mssdk", "bsync", "abtest", "ug-ad", "impression", "doubleclick",
    "googleads", "tanx", "cpro", "pos.baidu", "hm.baidu", "umeng",
)

# 明确是正常内容的域名（出现在"放行"列表时可以忽略）
CONTENT_KEEP = (
    "p3-novel", "p6-novel", "p9-novel", "douyinvod", "douyinpic", "byteimg",
    "fqnovelpic", "fqnovelstatic", "bytegecko", "bytedns", "api5-normal",
    "api3-normal", "snssdk.com/api", "ecombdapi", "icloud", "apple",
)


def is_ad_ish(host: str) -> bool:
    h = host.lower()
    return any(k in h for k in AD_KEYWORDS)


def _has_answer(b64: str) -> bool:
    """从 AdGuard 日志里的 base64 DNS 报文判断是否有实际答案（过滤 NXDOMAIN 噪音）"""
    if not b64:
        return False
    try:
        import base64

        raw = base64.b64decode(b64)
        if len(raw) < 12:
            return False
        return int.from_bytes(raw[6:8], "big") > 0  # ANCOUNT
    except Exception:
        return True


def is_content(host: str) -> bool:
    h = host.lower()
    return any(k in h for k in CONTENT_KEEP)


def read_querylog(minutes: int) -> tuple[Counter, Counter]:
    """返回 (放行的广告域名, 被拦截的广告域名)"""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    allowed: Counter = Counter()
    blocked: Counter = Counter()

    files = sorted(QUERYLOG_DIR.glob("querylog.json*"), key=lambda p: p.stat().st_mtime)
    for f in files:
        try:
            with f.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    ts = rec.get("T", "")
                    try:
                        t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    except Exception:
                        continue
                    if t < cutoff:
                        continue
                    host = (rec.get("QH") or "").lower()
                    if not host or not is_ad_ish(host):
                        continue
                    res = rec.get("Result") or {}
                    if res.get("IsFiltered"):
                        blocked[host] += 1
                    else:
                        # ANCOUNT=0 说明上游根本没有这个域名（NXDOMAIN），
                        # 这类"放行"是噪音，不算漏网
                        if not _has_answer(rec.get("Answer") or ""):
                            continue
                        allowed[host] += 1
        except OSError:
            continue
    return allowed, blocked


def read_diag(minutes: int) -> Counter:
    """最近 N 分钟内手机连接过的域名（CONNECT 目标）"""
    cutoff = time.time() - minutes * 60
    hosts: Counter = Counter()
    if not DIAG_LOG.exists():
        return hosts
    today = time.strftime("%Y-%m-%d")
    try:
        mtime = DIAG_LOG.stat().st_mtime
    except OSError:
        return hosts
    if time.time() - mtime > 86400:
        return hosts
    with DIAG_LOG.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = re.match(r"^(\d\d):(\d\d):(\d\d) CONNECT target=([^:]+)", line)
            if not m:
                continue
            hh, mm, ss, host = m.group(1), m.group(2), m.group(3), m.group(4)
            # diag.log 的时间是容器本地时间（UTC），换算成本地时区
            ts = datetime.fromtimestamp(
                datetime.strptime(f"{today} {hh}:{mm}:{ss}", "%Y-%m-%d %H:%M:%S")
                .replace(tzinfo=timezone.utc).timestamp()
            )
            if ts < datetime.now() - timedelta(seconds=minutes * 60):
                continue
            hosts[host.lower()] += 1
    return hosts


def main() -> int:
    minutes = int(sys.argv[1]) if len(sys.argv) > 1 else 15
    allowed, blocked = read_querylog(minutes)
    connects = read_diag(minutes)

    print(f"\n=== AdGuardHome DNS：最近 {minutes} 分钟广告类域名 ===")
    print(f"{'状态':<6}{'次数':>7}  域名")
    if not allowed and not blocked:
        print("  （无广告类查询；App 可能没在跑，或流量没经过本机 DNS）")
    for host, n in blocked.most_common(15):
        print(f"{'已拦截':<6}{n:>7}  {host}")
    for host, n in allowed.most_common(20):
        flag = "（内容域名，正常放行）" if is_content(host) else "（漏网？补黑名单）"
        print(f"{'放行':<6}{n:>7}  {host} {flag}")

    print(f"\n=== mitmproxy：最近 {minutes} 分钟连接过的域名（前后各 10）===")
    for host, n in connects.most_common(10):
        print(f"{n:>7}  {host}")

    if PINNED_FILE.exists():
        pinned = [l.strip() for l in PINNED_FILE.read_text(encoding="utf-8").splitlines()
                  if l.strip() and not l.startswith("#")]
        if pinned:
            print("\n=== 已识别为 SSL Pinning（自动透传，无法解密）===")
            for h in pinned:
                print(f"  {h}")

    print("\n提示：看到广告的瞬间执行本脚本；若「放行」里出现 ads*/广告域名 → 补规则；")
    print("      若放行的都是内容域名 → 广告与内容同源，只能靠解密改写，但该 App 已证书固定。\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
