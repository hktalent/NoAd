"""
mitmproxy 广告拦截脚本（方案 C 核心组件）

功能：
1. 读取 rules/ 目录下的域名黑名单与 URL 关键词规则
2. 对匹配的 HTTP/HTTPS 请求直接返回空响应（204 No Content）或 403
3. 记录被拦截的请求到日志，便于分析与调优规则
4. 重点针对"红果短剧"等国内 App 的广告域名

2026-11-14 重要修正（第二道防线）：
    DNS 层（AdGuardHome）才是主拦截，但它一旦挂掉（历史上因为容器 IP 冲突
    静默退出 6 小时），广告域名就全部恢复正常解析，红果立刻开始拉广告。
    mitmproxy 这边过去只有"域名黑名单 + URL 关键词"，且**名单里根本没有红果
    真正的广告域名**（ads3/ads5、p*-ad-sign、ecombd* 等只写在 AdGuardHome 里），
    所以 DNS 一挂就完全裸奔。

    现在补上：
    - AD_HOST_PATTERNS：字节系广告域名正则（与 scripts/policy.py 的硬封档一致），
      不依赖 AdGuardHome 也能拦；
    - http_connect()：在 CONNECT 阶段就拒绝，省掉握手/重试，也覆盖"证书固定、
      根本解不开"的域名（这类域名过去能连上是因为 DNS 没拦）；
    - SAFE_HOST_PATTERNS：内容/基础设施白名单，任何情况下都不拦，
      避免"封得太狠导致一直转圈"。

使用：
    mitmdump -s block_ads.py

环境变量：
    BLOCKLIST_DIR  规则文件目录，默认 /home/mitmproxy/rules
    BLOCK_LOG      拦截日志路径，默认 /home/mitmproxy/.mitmproxy/blocked.log
"""

import os
import re
import time
from pathlib import Path
from mitmproxy import http, ctx

# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
BLOCKLIST_DIR = Path(os.environ.get("BLOCKLIST_DIR", "/home/mitmproxy/rules"))
BLOCK_LOG = Path(os.environ.get("BLOCK_LOG", "/home/mitmproxy/.mitmproxy/blocked.log"))

# ---------------------------------------------------------------------------
# 内置兜底黑名单（规则文件加载失败时使用）
# ⚠️ 只放确认的广告域名，不放核心 API 域名（如 api.snssdk.com），否则 App 无法用
# ---------------------------------------------------------------------------
FALLBACK_DOMAINS = {
    "ad.toutiao.com",
    "ad-sdk.snssdk.com",
    "api-access.skq-one.com",
    "adservice.google.com",
    "doubleclick.net",
    "googlesyndication.com",
    "umeng.com",
    "umengcloud.com",
    "cnzz.com",
    "talkingdata.com",
}

# ---------------------------------------------------------------------------
# 字节系广告域名正则（与 AdGuardHome 的 stable-exp 硬封档保持一致）
#
# 命名规律（2026-11 实测）：
#   ads<N>-normal-<集群>.zijieapi.com     广告请求/竞价 API（集群会 lq/lf/xh 轮换）
#   p<N>-ad-sign.byteimg.com              广告素材签名 CDN
#   p<N>-mgsdk-sign.byteimg.com           广告落地模板/激励视频相关素材
#   p<N>-item / p<N>-aio.ecombdimg.com    电商广告素材
#   isaas*/ecom*-normal-*/ec*-core-*.ecombdapi.com  电商广告接口
#   mon<N>-misc-*.fqnovel.com             广告埋点/上报
#   log*/rtlog*-applog*.fqnovel.com       行为埋点（配合广告归因）
#   pangolin*/pgltt.*                     穿山甲 SDK（第三方 App 推广）
# ---------------------------------------------------------------------------
AD_HOST_PATTERNS = [
    r"^ads\d*-normal-[\w-]+\.zijieapi\.com$",
    r"^ads\d*-normal-[\w-]+\.fqnovel\.com$",
    r"^[\w-]*-ad-sign\.byteimg\.com$",
    r"^[\w-]*-mgsdk-sign\.byteimg\.com$",
    r"^p\d+-item\.ecombdimg\.com$",
    r"^p\d+-aio\.ecombdimg\.com$",
    r"^isaas\d*-normal-[\w-]+\.ecombdapi\.com$",
    r"^ec\d+-core-[\w-]+\.ecombdapi\.com$",
    r"^ecom\d+-normal-[\w-]+\.ecombdapi\.com$",
    r"^mon\d*-misc-[\w-]+\.fqnovel\.com$",
    r"^log\d*-applog[\w-]*\.fqnovel\.com$",
    r"^rtlog\d*-applog[\w-]*\.fqnovel\.com$",
    r"^applog\.zijieapi\.com$",
    r"^rtapplog\.zijieapi\.com$",
    r"^pgltt\.pangolin-sdk-toutiao\.com$",
    r"^pangolin[\w.]*\.(com|sgsnssdk\.com)$",
    r"^.*\.app-ads-services\.com$",
    r"^.*\.chinaliftoff\.io$",
    r"^.*\.miaozhen\.com$",
    r"^.*\.reachmax\.cn$",
    r"^.*\.(iliao\.com|ailiao\.mobi|mosheng\.com)$",
    # 拼多多系（用户明确要求全封）
    r"^[\w-]*\.(pinduoduo\.com|yangkeduo\.com|pddpic\.com|pddugc\.com|pddcdn\.com|temu\.com)$",
]

# ---------------------------------------------------------------------------
# 内容 / 基础设施白名单：任何情况下都不拦（拦了会转圈、无法播放）
# 命中白名单优先级高于 AD_HOST_PATTERNS
# ---------------------------------------------------------------------------
SAFE_HOST_PATTERNS = [
    r"^(api|api\d+|api\d+-\w+|frontier[\w-]*)\.fqnovel\.com$",
    r"^[\w-]*\.(douyinpic|douyinvod|fqnovelpic|qznovelvod|bytegecko)\.com$",
    r"^[\w-]*novel-sign\.byteimg\.com$",          # 正片封面/视频签名 CDN
    r"^[\w-]*reading-sign\.fqnovelpic\.com$",
    r"^(gecko|tnc|mssdk|bsync|saveu|polaris)[\w-]*\.(zijieapi|snssdk)\.com$",
    r"^(i|is|i-lq|is-lq|reading|reading-lq)\.snssdk\.com$",
    r"^pitaya\.bytedance\.com$",
    r"^content-open\.douyin\.com$",
    r"^[\w-]*\.(apple|icloud|mzstatic)\.com(\.cn)?$",
]

AD_HOST_RES = [re.compile(p, re.IGNORECASE) for p in AD_HOST_PATTERNS]
SAFE_HOST_RES = [re.compile(p, re.IGNORECASE) for p in SAFE_HOST_PATTERNS]

# ---------------------------------------------------------------------------
# CONNECT 阶段硬拒（403）只给"纯上报/遥测"域名 —— App 对这类失败无感。
# 广告 API / 广告图片一律软拦（放行隧道 + request 钩子给空响应），
# 否则红果会把"广告资源加载失败"当成"播放失败"，正片直接进不去。
# ---------------------------------------------------------------------------
TRACK_HOST_PATTERNS = [
    r"^applog\.zijieapi\.com$",
    r"^rtapplog\.zijieapi\.com$",
    r"^log\d*-applog[\w-]*\.(fqnovel|zijieapi)\.com$",
    r"^rtlog\d*-applog[\w-]*\.(fqnovel|zijieapi)\.com$",
    r"^mon\d*-misc-[\w-]+\.fqnovel\.com$",
    r"^mon\.zijieapi\.com$",
    r"^pgltt\.pangolin-sdk-toutiao\.com$",
    r"^pangolin[\w.]*\.(com|sgsnssdk\.com)$",
    r"^.*\.(miaozhen|reachmax)\.(com|cn)$",
    r"^.*\.chinaliftoff\.io$",
    r"^.*\.app-ads-services\.com$",
    r"^dig\.bdurl\.net$",
    r"^ad\.toutiao\.com$",
]
TRACK_HOST_RES = [re.compile(p, re.IGNORECASE) for p in TRACK_HOST_PATTERNS]

# 广告图片域名：软拦时返回 1x1 透明 PNG（占位），比 204 更不容易被图片库当成错误
IMAGE_HOST_RES = [
    re.compile(r"-ad-sign\.byteimg\.com$", re.IGNORECASE),
    re.compile(r"\.ecombdimg\.com$", re.IGNORECASE),
    re.compile(r"^ad[\w-]*\.(douyinpic|byteimg)\.com$", re.IGNORECASE),
]

# 1x1 透明 PNG
_PNG_1X1 = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
    "890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
)

HARD_CONNECT = os.environ.get("ADG_HARD_CONNECT", "0") == "1"

# ---------------------------------------------------------------------------

domain_blocklist: set[str] = set()
url_keywords: list[str] = []          # URL 中包含这些关键词即拦截
path_keywords: list[str] = []         # 仅匹配 path 部分
last_load_time: float = 0.0
RELOAD_INTERVAL = 60.0                # 每 60 秒重新加载一次规则


def load_rules() -> None:
    """从 rules/ 目录加载所有 .txt 规则文件"""
    global domain_blocklist, url_keywords, path_keywords, last_load_time

    domains: set[str] = set()
    urls: list[str] = []
    paths: list[str] = []

    if not BLOCKLIST_DIR.exists():
        ctx.log.warn(f"[block_ads] 规则目录不存在: {BLOCKLIST_DIR}")
        domain_blocklist = FALLBACK_DOMAINS
        return

    for rule_file in sorted(BLOCKLIST_DIR.glob("*.txt")):
        try:
            for line in rule_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # AdGuard/hosts 格式：||domain.com^
                if line.startswith("||") and line.endswith("^"):
                    body = line[2:-1].lower()
                    # 通配规则（含 *）交给 AD_HOST_PATTERNS / URL 关键词处理
                    if "*" in body:
                        urls.append(body.replace("*", ""))
                    else:
                        domains.add(body)
                elif "*" in line:
                    urls.append(line.replace("*", ""))
                else:
                    domains.add(line.lower())
        except Exception as e:
            ctx.log.error(f"[block_ads] 读取规则文件失败 {rule_file}: {e}")

    domain_blocklist = domains if domains else FALLBACK_DOMAINS
    url_keywords = urls
    path_keywords = paths
    last_load_time = time.time()
    ctx.log.info(
        f"[block_ads] 规则已加载: 域名 {len(domain_blocklist)} 条, "
        f"通配关键词 {len(url_keywords)} 条, 广告正则 {len(AD_HOST_RES)} 条"
    )


def maybe_reload() -> None:
    if time.time() - last_load_time > RELOAD_INTERVAL:
        load_rules()


def is_safe(host: str) -> bool:
    return any(p.search(host) for p in SAFE_HOST_RES)


def is_ad_host(host: str) -> bool:
    if is_safe(host):
        return False
    if any(p.search(host) for p in AD_HOST_RES):
        return True
    # 精确 / 子域匹配规则文件里的域名
    if host in domain_blocklist:
        return True
    for d in domain_blocklist:
        if host.endswith("." + d):
            return True
    return False


def is_url_blocked(url: str, path: str) -> bool:
    for kw in url_keywords:
        if kw and kw in url:
            return True
    for kw in path_keywords:
        if kw and kw in path:
            return True
    return False


def log_block(flow: http.HTTPFlow, reason: str) -> None:
    try:
        BLOCK_LOG.parent.mkdir(parents=True, exist_ok=True)
        # 自我限长：超过 20MB 轮转成 .1，避免日志无限膨胀拖慢磁盘
        try:
            if BLOCK_LOG.exists() and BLOCK_LOG.stat().st_size > 20 * 1024 * 1024:
                bak = BLOCK_LOG.with_suffix(BLOCK_LOG.suffix + ".1")
                if bak.exists():
                    bak.unlink()
                BLOCK_LOG.rename(bak)
        except Exception:
            pass
        with BLOCK_LOG.open("a", encoding="utf-8") as f:
            f.write(
                f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t"
                f"{reason}\t{flow.request.method}\t{flow.request.pretty_url}\n"
            )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# mitmproxy 钩子
# ---------------------------------------------------------------------------
def load(_loader) -> None:
    load_rules()


def http_connect(flow: http.HTTPFlow) -> None:
    """
    CONNECT 阶段拒绝 —— 只针对"纯上报/遥测"类域名。

    ⚠️ 2026-12-08 重要修正：以前这里对所有广告域名统一返 403 CONNECT，
    结果把"红果短剧"打成"视频无法播放"。原因：

      App 播放一集之前，会先并行请求广告位（isaas*/ec*/ecombdapi）、
      广告图片（p*-ad-sign.byteimg.com、p*-item.ecombdimg.com）。
      这些请求在 CONNECT 阶段被 403 掉 = TCP 直接失败，
      App 判定"广告资源加载失败 → 整段播放失败"，于是每 30 秒重试一轮，
      永远进不了正片（日志里能看到同一批域名无限重连）。

      而上报/统计类域名（applog、mon-misc、pangolin、miaozhen…）
      App 本来就是 fire-and-forget，失败无感，硬拒最省流量。

    软拦截策略（默认）：
      - 遥测域名 → CONNECT 403（快、省流量）
      - 广告 API → 放行进 request 钩子，返回空响应（App 认为"没广告"，正常播放）
      - 广告图片 → 放行进 request 钩子，返回 1x1 透明图（占位、不报错）

    想要回到"全量 403 硬拦"（副作用是可能触发播放失败）：
      在 compose 里给 mitmproxy 加环境变量 ADG_HARD_CONNECT=1
    """
    maybe_reload()
    host = (flow.request.pretty_host or "").lower()
    if not host:
        return
    if not is_ad_host(host):
        return

    if HARD_CONNECT or any(r.search(host) for r in TRACK_HOST_RES):
        log_block(flow, f"CONNECT-403:{host}")
        flow.response = http.Response.make(
            403,
            b"blocked",
            {"Content-Type": "text/plain", "Connection": "close"},
        )
        return

    # 软拦：只记一笔，隧道照常建立，由 request 钩子给"空响应"
    log_block(flow, f"CONNECT-soft:{host}")


def request(flow: http.HTTPFlow) -> None:
    maybe_reload()

    req = flow.request
    host = (req.pretty_host or "").lower()
    url = req.pretty_url
    path = req.path

    # 1. 广告域名（正则 + 规则文件）
    if is_ad_host(host):
        # 广告图片 → 返回 1x1 透明图；其余 → 204/空 JSON。
        # 目的：让 App 认为"广告资源正常但没有内容"，避免它把加载失败当成播放失败。
        if any(r.search(host) for r in IMAGE_HOST_RES):
            log_block(flow, f"DOMAIN-IMG:{host}")
            flow.response = http.Response.make(
                200,
                _PNG_1X1,
                {"Content-Type": "image/png", "Content-Length": str(len(_PNG_1X1))},
            )
            return
        log_block(flow, f"DOMAIN:{host}")
        flow.response = http.Response.make(
            204,  # No Content —— 客户端认为加载成功但内容为空，不易触发重试
            b"",
            {"Content-Type": "text/plain"},
        )
        return

    # 2. URL 关键词
    if is_url_blocked(url, path):
        log_block(flow, f"URL-KEYWORD:{host}")
        flow.response = http.Response.make(204, b"", {"Content-Type": "text/plain"})
        return

    # 3. 红果短剧专属：拦截已知广告接口路径（仅匹配明确的广告 API）
    if host.endswith("snssdk.com") or host.endswith("toutiao.com"):
        ad_paths = ("/api/ad/", "/api/ads/", "/ad_feed", "/ad_info", "/getad", "/fetchad")
        for p in ad_paths:
            if p in path:
                log_block(flow, f"HONGGUO-PATH:{host}{path}")
                flow.response = http.Response.make(204, b"", {"Content-Type": "text/plain"})
                return


def response(flow: http.HTTPFlow) -> None:
    """
    响应阶段二次拦截：对于 DNS 层未拦住、且响应明显是广告的情况进行清空。
    （字节系响应体被证书固定，实际不会走到这里；保留给可解密的第三方 SDK）
    """
    pass
