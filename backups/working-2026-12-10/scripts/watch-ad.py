#!/usr/bin/env python3
"""
watch-ad.py —— 实时盯广告流量（在广告出现的那一刻抓现行）

用法：广告一出现就运行，让它跑 2 分钟：
    python3 scripts/watch-ad.py            # 默认 120 秒
    python3 scripts/watch-ad.py 300        # 5 分钟

输出每一行：次数/域名/当前 DNS 状态/是否本轮首次出现。
  标记「拦截」但仍在连 = App 在撞墙（对功能有影响也说明规则在起作用）
  标记「放行」且「首次」   = 广告或内容的真实来源，重点看它

这是回答"到底哪一次请求把广告拉下来的"最快的办法。
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

PROJECT_DIR = __file__.rsplit("/scripts/", 1)[0]
DIAG = f"{PROJECT_DIR}/mitmproxy/certs/diag.log"
LOCAL_TZ = timezone(timedelta(hours=8))
POLL = 3.0


def dig(host: str) -> str:
    r = subprocess.run(["dig", "+short", "+time=1", "+tries=1", "@127.0.0.1", "-p", "8053", host, "A"],
                       capture_output=True, text=True).stdout.strip()
    if "0.0.0.0" in r:
        return "拦截"
    return "放行" if r else "NXDOMAIN"


def main() -> None:
    secs = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 120
    seen: set[str] = set()
    cache: dict[str, str] = {}
    per: Counter[str] = Counter()
    t_end = time.time() + secs
    print(f"实时监控 {secs}s（Ctrl-C 结束）...\n")
    try:
        f = open(DIAG, encoding="utf-8", errors="replace")
        f.seek(0, 2)
        while time.time() < t_end:
            line = f.readline()
            if not line:
                time.sleep(POLL / 5)
                continue
            m = re.match(r"^(\d\d):(\d\d):(\d\d) CONNECT target=([^:\s]+)", line)
            if not m:
                continue
            host = m.group(4).lower()
            if re.fullmatch(r"[0-9.]+", host):
                continue
            per[host] += 1
            if host not in cache:
                cache[host] = dig(host)
            flag = ""
            if host not in seen:
                seen.add(host)
                flag = "  <== 本轮首次出现"
            ts = datetime.now(LOCAL_TZ).strftime("%H:%M:%S")
            print(f"{ts}  {cache[host]:>7}  {host}{flag}")
    except KeyboardInterrupt:
        pass

    print("\n=== 汇总（按连接次数）===")
    for h, n in per.most_common(25):
        print(f"  {n:>4}  {cache.get(h,''):>7}  {h}")


if __name__ == "__main__":
    main()
