#!/usr/bin/env python3
"""
policy-audit.py —— 规则与真实流量的交叉核对

解决的是这个反复出现的问题：
  · **过度拦截**：某个域名被 DNS 沉洞了，但 App 每一个请求都还在连它（连不通），
    表现为视频转圈 / 功能失效。本脚本把"被拦但仍在连"的域名排出来。
  · **漏网**：某个域名被放行了，但名字像广告/埋点，说明黑名单有缺口。

用法
----
  python3 scripts/policy-audit.py [分钟]          # 默认 30
  python3 scripts/policy-audit.py 60 --all        # 连放行清单一起打印

判读
----
  被拦但高频连（>50 次） 且名字像基础设施 → 规则过度拦截，考虑加 @@ 放行
  被拦但低频（<10 次）                     → App 探测/降级用，可忽略
  放行且名字像广告/埋点                    → 补规则
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

PROJECT_DIR = __file__.rsplit("/scripts/", 1)[0]
DIAG = f"{PROJECT_DIR}/mitmproxy/certs/diag.log"

INFRA_HINT = re.compile(
    r"(frontier|gecko|tnc|mssdk|bsync|saveu|polaris|pitaya|api\d*-normal|content-open|"
    r"douyinpic|fqnovelpic|douyinvod|bytedns|aioho|gtvvod|huoshan|i\.snssdk|is\.snssdk|timon)",
    re.I,
)
AD_HINT = re.compile(
    r"(ad-sign|advert|pangolin|csj|gromore|ecombd|isaas|ec\d-|ecom|applog|rtlog|mon\d|"
    r"ma\.zijie|dig\.bdurl|doubleclick|googleads)",
    re.I,
)


def local_mtime_to_dt(hh: int, mm: int, ss: int) -> datetime:
    """diag.log 是容器 UTC 时间，这里换算成本地朴素时间"""
    t = datetime.combine(datetime.now().date(), datetime.min.time()).replace(hour=hh, minute=mm, second=ss)
    return t.replace(tzinfo=timezone.utc).astimezone().replace(tzinfo=None)


def resolve(host: str) -> str:
    r = subprocess.run(
        ["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", "-p", "8053", host, "A"],
        capture_output=True, text=True,
    ).stdout.strip()
    return r


def main() -> None:
    minutes = 30
    show_all = False
    for a in sys.argv[1:]:
        if a.isdigit():
            minutes = int(a)
        elif a == "--all":
            show_all = True

    cut = datetime.now() - timedelta(minutes=minutes)
    hosts: Counter[str] = Counter()
    try:
        with open(DIAG, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^(\d\d):(\d\d):(\d\d) CONNECT target=([^:]+)", line)
                if not m:
                    continue
                if local_mtime_to_dt(int(m.group(1)), int(m.group(2)), int(m.group(3))) < cut:
                    continue
                hosts[m.group(4).lower()] += 1
    except FileNotFoundError:
        sys.exit(f"找不到 {DIAG}")

    if not hosts:
        sys.exit("最近窗口内没有代理连接记录（App 没走代理）")

    blocked_used, allowed = [], []
    for h, n in hosts.most_common():
        if re.fullmatch(r"[0-9.]+", h):
            continue
        ans = resolve(h)
        (blocked_used if "0.0.0.0" in ans else allowed).append((h, n))

    print(f"=== 最近 {minutes} 分钟：被 DNS 拦截、但 App 仍在连的域名 ===")
    if not blocked_used:
        print("  （无）")
    for h, n in blocked_used:
        flag = ""
        if AD_HINT.search(h):
            flag = ""  # 广告域名被拦是对的
        elif n >= 50 and INFRA_HINT.search(h):
            flag = "  <== 疑似过度拦截（基础设施域名），建议放行"
        elif n >= 200:
            flag = "  <== 高频重试，检查是否影响功能"
        print(f"  {n:>5} 次  {h}{flag}")

    print(f"\n=== 放行清单（{len(allowed)} 个）===")
    for h, n in (allowed if show_all else [x for x in allowed if AD_HINT.search(x[0])]):
        print(f"  {n:>5} 次  {h}")
    if not show_all:
        suspicious = [x for x in allowed if AD_HINT.search(x[0])]
        if not suspicious:
            print("  （没有名字像广告/埋点的放行域名）")

    print(f"\n提示: 过度拦截用 `python3 scripts/policy.py stable` 切档；补规则请改 policy.py 的 AD_BLOCK。")


if __name__ == "__main__":
    main()
