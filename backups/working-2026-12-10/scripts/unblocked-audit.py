#!/usr/bin/env python3
"""
unblocked-audit.py —— 列出"当前被放行、但名字像广告/推广/追踪"的域名

用途：回答"还有哪些广告域名叫我没拦"，把 DNS 层能看见的缺口一次排干净。
注意：iOS 上真正看不到的是**内容 CDN 上的广告素材**（证书固定），本脚本列不进去，
     那部分只能靠 Android/Frida 从 JSON 里剔除。

用法：
  python3 scripts/unblocked-audit.py            # 最近 6 小时
  python3 scripts/unblocked-audit.py 24         # 最近 24 小时
  python3 scripts/unblocked-audit.py 6 --all    # 连不像是广告的也列出来
"""

from __future__ import annotations

import glob
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

PROJECT_DIR = __file__.rsplit("/scripts/", 1)[0]
QLOG = f"{PROJECT_DIR}/adguard/work/data/querylog.json*"
LOCAL_TZ = timezone(timedelta(hours=8))

# 名字像"广告 / 推广 / 追踪 / 电商"
AD_LIKE = re.compile(
    r"(^|\.|-|_)("
    r"ad|ads|adx|adn|adm|adserver|adlog|adclick|adfront|advert|adv|"
    r"cpc|cpm|cps|cpa|cpd|"
    r"ssp|dsp|rtb|bid|bidswitch|prebid|"
    r"track|tracker|tracking|click|clk|imp|impression|monitor|stat|stats|"
    r"log|logs|loggw|report|beacon|collect|"
    r"promo|promotion|market|mkt|mktm|mall|shop|store|buy|cart|"
    r"union|aff|affiliate|tuiguang|tg|"
    r"download|install|apk|ipa|lp|land|landing|"
    r"gdt|tanx|alimama|pangolin|csj|gromore|bytedancead|"
    r"doubleclick|googleads|amazon-adsystem|rubicon|scorecard|adsystem|"
    r"umeng|cnzz|talkingdata|jpush|bugly|getui|igexin"
    r")($|\.|-|_)",
    re.I,
)

# 与本任务无关的系统/常用 App 噪声（不列，避免刷屏）
NOISE = re.compile(
    r"(apple|icloud|mzstatic|itunes|cdn-apple|ls\.apple|ess\.apple|feishu|larkoffice|"
    r"doubao|trae|amap|autonavi|baidu\.com|aliyun|alicdn|wx\.qq|weixin|qpic|"
    r"smartmidea|midea|chinamobile|10086|speedtest|cellrebel|onetrust|cookielaw|"
    r"firebase|crashlytics|googleapis|gstatic|google\.com|gvt1|"
    r"jpush|cn\.jpush)", re.I,
)


def has_answer(result: dict) -> bool:
    """过滤 NXDOMAIN。

    注意：AdGuardHome 对"缓存命中/未记录上游应答"的正常查询，Answer 字段是空的，
    不能因此把它们当 NXDOMAIN 排除（否则放行清单会变成 0 条）。
    只有 Answer 非空且解析出 ANCOUNT==0 时才算"无应答"。
    """
    ans = result.get("Answer") or ""
    if not ans:
        return True
    try:
        import base64
        raw = base64.b64decode(ans + "=" * (-len(ans) % 4))
        # ANCOUNT 在 DNS 头的第 6-7 字节
        return len(raw) > 12 and int.from_bytes(raw[6:8], "big") > 0
    except Exception:
        return True


def main() -> None:
    hours = 6
    show_all = "--all" in sys.argv
    for a in sys.argv[1:]:
        if a.isdigit():
            hours = int(a)
    cut = datetime.now(LOCAL_TZ) - timedelta(hours=hours)

    allowed: Counter[str] = Counter()
    blocked: Counter[str] = Counter()
    for f in glob.glob(QLOG):
        for line in open(f, encoding="utf-8", errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                t = datetime.fromisoformat(d["T"].replace("Z", "+00:00")).astimezone(LOCAL_TZ)
            except Exception:
                continue
            if t < cut:
                continue
            h = d.get("QH", "").lower()
            if not h:
                continue
            r = d.get("Result", {})
            if r.get("IsFiltered"):
                blocked[h] += 1
            elif has_answer(r):
                allowed[h] += 1

    print(f"=== 最近 {hours} 小时：被放行的域名 {len(allowed)} 个，被拦截 {len(blocked)} 个 ===\n")
    picks = [(h, n) for h, n in allowed.most_common() if not NOISE.search(h) and (show_all or AD_LIKE.search(h))]
    if not picks:
        print("没有'名字像广告'的放行域名。")
    print(f"{'次数':>5}  {'域名':45} 判定")
    for h, n in picks[:60]:
        print(f"{n:>5}  {h:45} {'像广告/推广' if AD_LIKE.search(h) else '未分类'}")

    print("\n--- 已拦截的（抽样 15，用于确认规则真的在跑）---")
    for h, n in blocked.most_common(15):
        print(f"{n:>5}  {h}")

    print("\n提示：确认要封的域名写进 scripts/policy.py 的 AD_BLOCK / TRACK_BLOCK /"
          " THIRD_PARTY_PROMO，再跑 python3 scripts/policy.py stable-exp。")


if __name__ == "__main__":
    main()
