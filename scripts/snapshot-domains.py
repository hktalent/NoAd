#!/usr/bin/env bash
# =============================================================================
# snapshot-domains.py —— 刷新"红果短剧 域名→IP 快照"
#
# 目的：不用每次都手工 dig，把域名的 用途 / 允许禁止 / 当前 IP 固化成一张表。
#   - 域名清单在下面 ALLOW / BLOCK 里维护（改这里，别改生成的 tsv）
#   - 输出 config/hongguo-domains.tsv
#   - IP 只作现场参考（字节系是多 CDN 轮询，分钟级变化），判定看 ALLOW/BLOCK
#
# 用法： python3 scripts/snapshot-domains.py [--host 127.0.0.1] [--port 8053]
# =============================================================================
import argparse
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
OUT = PROJECT / "config" / "hongguo-domains.tsv"

# 必须放行：封了就是"点播放一直转圈 / 网络错误"
ALLOW = [
    ("api5-normal-lq.fqnovel.com", "内容API/推荐流"),
    ("api5-normal-lf.fqnovel.com", "内容API(备用集群)"),
    ("frontier100-toutiao-lf.fqnovel.com", "内容下发/配置"),
    ("gecko5-lq.zijieapi.com", "Gecko 资源/配置包"),
    ("tnc0-aliec2.zijieapi.com", "网络配置(TNC)"),
    ("bsync3-normal-lq.zijieapi.com", "同步/配置"),
    ("i.snssdk.com", "SDK 基础接口"),
    ("i-lq.snssdk.com", "SDK 基础接口(lq)"),
    ("ecomuser.snssdk.com", "电商用户态接口"),
    ("p11.douyinpic.com", "封面/图片 CDN"),
    ("p26.douyinpic.com", "封面/图片 CDN"),
    ("p3.douyinpic.com", "封面/图片 CDN"),
    ("p3-sign.douyinpic.com", "签名图片 CDN"),
    ("p3-webcast.douyinpic.com", "播放器素材/封面(放行!误封=不能播)"),
    ("p11-webcast.douyinpic.com", "播放器素材/封面(放行!误封=不能播)"),
    ("p3-novel-sign.byteimg.com", "正片封面签名 CDN"),
    ("p6-novel-sign.byteimg.com", "正片封面签名 CDN"),
    ("p9-novel-sign.byteimg.com", "正片封面签名 CDN"),
    ("p3-novel.byteimg.com", "正片素材 CDN"),
    ("p6-novel.byteimg.com", "正片素材 CDN"),
    ("lf3-reading.fqnovelpic.com", "阅读/播放静态资源"),
    ("p3-reading-sign.fqnovelpic.com", "播放资源签名"),
    ("v3-reading.qznovelvod.com", "视频 CDN(播放主链路)"),
    ("v6-reading.qznovelvod.com", "视频 CDN"),
    ("v9-reading.qznovelvod.com", "视频 CDN"),
    ("webcast3-open-lf.douyin.com", "播放器 open 接口(放行!误封=不能播)"),
    ("webcast5-open-lf.douyin.com", "播放器 open 接口(放行!误封=不能播)"),
    ("webcast3-open-lq.douyin.com", "播放器 open 接口(放行!误封=不能播)"),
    ("webcast5-open-lq.douyin.com", "播放器 open 接口(放行!误封=不能播)"),
    ("pitaya.bytedance.com", "埋点白名单(内容相关)"),
    ("content-open.douyin.com", "内容开放接口"),
    ("pull-flv-l6.douyincdn.com", "直播/FLV 拉流"),
]

# 应当拦截：广告 / 埋点 / 归因
BLOCK = [
    ("ads3-normal-lq.zijieapi.com", "广告竞价 API"),
    ("ads5-normal-lq.zijieapi.com", "广告竞价 API"),
    ("ads3-normal-lf.zijieapi.com", "广告竞价 API"),
    ("p3-ad-sign.byteimg.com", "广告素材签名 CDN"),
    ("p9-ad-sign.byteimg.com", "广告素材签名 CDN"),
    ("p3-item.ecombdimg.com", "电商广告素材"),
    ("p3-aio.ecombdimg.com", "电商广告聚合素材"),
    ("p26-item.ecombdimg.com", "电商广告素材"),
    ("isaas5-normal-lq.ecombdapi.com", "电商广告接口"),
    ("ec3-core-lq.ecombdapi.com", "电商广告核心接口"),
    ("ecom3-normal-lq.ecombdapi.com", "电商广告接口"),
    ("mon11-misc-lq.fqnovel.com", "广告埋点"),
    ("applog.zijieapi.com", "行为埋点"),
    ("log5-applog-lf.fqnovel.com", "行为埋点"),
    ("pgltt.pangolin-sdk-toutiao.com", "穿山甲 SDK"),
    ("dig.bdurl.net", "归因跳转"),
    ("ma.zijieapi.com", "广告归因/监控"),
]

# 已被封但实测无害（保持现状，不要因此去"修复"）
BLOCK_OK = [
    ("vas.snssdk.com", "虚拟服务/支付前查；已封，播放不受影响"),
    ("lf-webcast-gr-sourcecdn.bytegecko.com", "bytegecko 播放源；已封，2026-12-10 实测可播"),
]


def resolve(host: str, domain: str) -> list[str]:
    try:
        out = subprocess.run(
            ["dig", "+short", "+time=3", "+tries=1", f"@{host}", "-p", str(PORT), domain, "A"],
            capture_output=True, text=True, timeout=8,
        ).stdout
    except Exception:
        return []
    return [l.strip() for l in out.splitlines() if l.strip() and l.strip()[0].isdigit()]


def main() -> int:
    global PORT
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8053)
    a = ap.parse_args()
    PORT = a.port

    rows, problems = [], []
    for group, label in ((ALLOW, "ALLOW"), (BLOCK, "BLOCK"), (BLOCK_OK, "BLOCK(设计)")):
        for domain, role in group:
            ips = resolve(a.host, domain)
            if not ips:
                verdict = "NXDOMAIN"
            elif ips[0] == "0.0.0.0":
                verdict = "BLOCK"
            else:
                verdict = "ALLOW"
            if label == "ALLOW" and verdict != "ALLOW":
                problems.append(f"{domain} 应放行却返回 {verdict}")
            if label.startswith("BLOCK") and verdict != "BLOCK":
                problems.append(f"{domain} 应拦截却返回 {verdict}")
            rows.append((domain, ",".join(ips) or "-", verdict, role))

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        f"# 红果短剧 域名→IP 快照（{stamp}，@{a.host}:{PORT} 实测）\n"
        "# 列: 域名\t解析IP\t判定\t用途\n"
        "# IP 是现场参考（字节系多 CDN 轮询，分钟级变化）；判定以 用途 列为准。\n"
        + "\n".join("\t".join(r) for r in rows) + "\n",
        encoding="utf-8",
    )
    print(f"已写入 {OUT}（{len(rows)} 条）")
    if problems:
        print("\n不一致项：")
        for p in problems:
            print("  ✘", p)
        return 1
    print("全部与预期一致 ✔")
    return 0


if __name__ == "__main__":
    sys.exit(main())
