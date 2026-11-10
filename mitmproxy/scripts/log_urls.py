"""
记录所有被 mitmproxy 解密的 HTTP/HTTPS 请求的完整 URL（host + path）。
用途：定位红果短剧广告素材的真实加载路径，以便在 hongguo-blocklist.txt 精准拦截。

只写日志，不修改流量。日志写入 /home/mitmproxy/.mitmproxy/urls.log
（宿主机路径 ./mitmproxy/certs/urls.log）。
"""

import time
from pathlib import Path
from mitmproxy import http

LOG = Path("/home/mitmproxy/.mitmproxy/urls.log")
# 只记录这些内容/CDN 域名的请求（解密后才有意义），减少噪音
INTERESTING = (
    "byteimg.com", "douyinpic.com", "fqnovelpic.com", "fqnovelstatic.com",
    "bytegecko.com", "snssdk.com", "zijieapi.com", "fqnovel.com",
    "bytedance.com", "toutiao.com", "douyin.com",
)


def _write(line: str) -> None:
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def request(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host.lower()
    if not any(host.endswith(d) for d in INTERESTING):
        return
    ts = time.strftime("%H:%M:%S")
    # 记录 method + host + path（path 含 query，能看到广告素材参数）
    _write(f"{ts}\t{flow.request.method}\t{host}\t{flow.request.path}")
