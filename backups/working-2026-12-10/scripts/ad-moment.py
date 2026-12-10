#!/usr/bin/env python3
"""
ad-moment.py —— 按时间点复盘"这一次为什么出广告 / 为什么转圈"

用户报"11:26:20 又出广告了"这种精确时间时，本脚本把那一刻前后的
① 代理连接（mitmproxy diag.log，容器内是 UTC，脚本自动换算本地时间）
② DNS 查询（AdGuardHome querylog，只列"前 30 分钟没查过"的新域名）
全部拉出来，并逐个核实当前 DNS 是否沉洞，直接指认"哪个域名是这次广告的来源"。

用法
----
  python3 scripts/ad-moment.py 11:26:20        # 复盘 11:26:20 前后 90 秒
  python3 scripts/ad-moment.py 11:26 --wide    # 前后 5 分钟
"""

from __future__ import annotations

import glob
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

PROJECT_DIR = __file__.rsplit("/scripts/", 1)[0]
DIAG = f"{PROJECT_DIR}/mitmproxy/certs/diag.log"
QLOG = f"{PROJECT_DIR}/adguard/work/data/querylog.json*"

LOCAL_TZ = timezone(timedelta(hours=8))
NOISE = re.compile(r"(apple|icloud|mzstatic|itunes|feishu|doubao|trae|amap|speedtest|jpush|bugly|"
                   r"weixin|qq\.com|taobao|tmall|alipay|jd\.com|ele\.me|ximalaya|google|firebase|"
                   r"smartmidea|midea|chinamobile|invalid)", re.I)


def dig(host: str) -> str:
    r = subprocess.run(["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", "-p", "8053", host, "A"],
                       capture_output=True, text=True).stdout.strip()
    if "0.0.0.0" in r:
        return "拦截"
    return "放行" if r else "NXDOMAIN"


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    hh, mm, *ss = sys.argv[1].split(":")
    wide = "--wide" in sys.argv
    span = 300 if wide else 90
    today = datetime.now(LOCAL_TZ).replace(tzinfo=None)
    center = today.replace(hour=int(hh), minute=int(mm), second=int(ss[0]) if ss else 0)
    w0, w1 = center - timedelta(seconds=span), center + timedelta(seconds=span)
    b0 = w0 - timedelta(minutes=30)

    # ---- ① 代理连接（diag.log 的时分秒是容器 UTC，换算成本地，同一天内足够）----
    conn, base = Counter(), Counter()
    for line in open(DIAG, encoding="utf-8", errors="replace"):
        m = re.match(r"^(\d\d):(\d\d):(\d\d) CONNECT target=([^:\s]+)", line)
        if not m:
            continue
        h, mi, se = int(m.group(1)), int(m.group(2)), int(m.group(3))
        # 日志是 UTC 的时分秒；只比较时分秒（同一天内足够）
        t = today.replace(hour=h, minute=mi, second=se) + timedelta(hours=8)  # 转成本地
        host = m.group(4).lower()
        if re.fullmatch(r"[\d.]+", host):
            continue
        if w0 <= t <= w1:
            conn[host] += 1
        elif b0 <= t < w0:
            base[host] += 1

    # ---- ② DNS 查询 ----
    q_now, q_base = Counter(), Counter()
    for f in glob.glob(QLOG):
        for line in open(f, encoding="utf-8", errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                t = datetime.fromisoformat(d["T"].replace("Z", "+00:00")).astimezone(LOCAL_TZ).replace(tzinfo=None)
            except Exception:
                continue
            host = d.get("QH", "").lower()
            if not host:
                continue
            if w0 <= t <= w1:
                q_now[host] += 1
            elif b0 <= t < w0:
                q_base[host] += 1

    print(f"=== 复盘 {center:%H:%M:%S}（前后 {span}s，本地时间）===")

    print("\n--- 代理看到的连接 ---")
    for h, n in conn.most_common(20):
        print(f"  {n:>4} 次  {h:44} {dig(h)}")

    print("\n--- 该时段新出现的 DNS 查询（前 30 分钟没有过，已剔除系统/无关 App）---")
    fresh = [(h, n) for h, n in q_now.most_common() if h not in q_base and not NOISE.search(h)]
    if not fresh:
        print("  （无）")
    for h, n in fresh[:25]:
        print(f"  {n:>3} 次  {h:44} {dig(h)}")

    print("\n判读: 状态为『放行』且是新出现的域名 = 这次广告/内容的实际来源；"
          "全为『拦截』说明广告来自已放行的同源 CDN 或本地缓存。")


if __name__ == "__main__":
    main()
