"""
自适应 TLS 解密（替代 mitmproxy 的 --ignore-hosts 整段透传）

问题背景：
    为了让红果短剧（字节系）能正常播放，之前的做法是把 snssdk.com / toutiao.com /
    zijieapi.com / fqnovel.com / byteimg.com ... 全部放进 --ignore-hosts，
    结果代理对这些域名完全透明 —— 广告流量看不见、更拦不住，只剩 DNS 层能用；
    而残存广告恰恰走在"和正常内容同一条链路"上（业务 API + 内容 CDN），DNS 无法区分。

本脚本做的事：
    1. 只有明确"内容/媒体 CDN、苹果系统域名"透传（见 rules/passthrough-hosts.txt）；
       业务 API / 广告 API 域名尝试正常解密，从而能按 URL、按响应内容拦截广告。
    2. 一旦某个域名真的启用了 SSL Pinning（客户端拒绝 mitmproxy 证书），
       脚本从 mitmproxy 日志里识别出来，落盘到 pinned-hosts.txt，
       之后该域名自动改为透传 —— 不会再反复失败、不会一直破坏 App。
    3. 所有解密后的请求交给 block_ads.py / log_urls.py 处理。

日志：
    /home/mitmproxy/.mitmproxy/adaptive_tls.log   （决策记录）
    /home/mitmproxy/.mitmproxy/pinned-hosts.txt   （学到的"证书固定"域名，持久化）
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

from mitmproxy import ctx
from mitmproxy.tls import ClientHelloData

RULES_FILE = Path(os.environ.get("PASSTHROUGH_RULES", "/home/mitmproxy/rules/passthrough-hosts.txt"))
PINNED_FILE = Path(os.environ.get("PINNED_HOSTS_FILE", "/home/mitmproxy/.mitmproxy/pinned-hosts.txt"))
LOG_FILE = Path(os.environ.get("ADAPTIVE_LOG", "/home/mitmproxy/.mitmproxy/adaptive_tls.log"))

RELOAD_INTERVAL = 300.0  # 5 分钟重载一次规则文件

# 兜底：即使规则文件丢了，这些也必须透传，否则内容/CDN 全挂
DEFAULT_PASSTHROUGH = [
    r"^10\.\d+\.\d+\.\d+",
    r"^172\.(1[6-9]|2[0-9]|3[01])\.\d+\.\d+",
    r"^192\.168\.\d+\.\d+",
    r"^127\.\d+\.\d+\.\d+",
    r"localhost",
    r"\.local",
    r"douyinvod\.com",
    r"douyinpic\.com",
    r"byteimg\.com",
    r"fqnovelpic\.com",
    r"fqnovelstatic\.com",
    r"bytegecko\.com",
    r"bytednsdoc\.com",
    r"bytedns1\.com",
    r"ecombdimg\.com",
    r"aioho\.com",
    r"gtvvod\.com",
    r"huoshanstatic\.com",
    r"apple\.com",
    r"icloud\.com",
    r"icloud-content\.com",
    r"mzstatic\.com",
]


def _host_of(data: ClientHelloData) -> str:
    """取本次 TLS 连接的目标主机（SNI 优先，其次 CONNECT 目标）"""
    sni = getattr(data.client_hello, "sni", None)
    if sni:
        return sni.lower()
    addr = data.context.server.address
    if addr:
        return str(addr[0]).lower()
    return ""


def _log(msg: str) -> None:
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n"
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


class AdaptiveTLS:
    """按域名决定是否解密；证书固定失败的域名自动降级为透传"""

    # 同一域名连续这么多次握手都失败（客户端在握手期断开），判定为证书固定
    PIN_THRESHOLD = 3

    def __init__(self) -> None:
        self.rules: list[re.Pattern] = []
        self.pinned: set[str] = set()
        self.last_load = 0.0
        self.loaded = False
        # host -> [尝试次数, 成功次数]
        self.stats: dict[str, list[int]] = {}

    # ------------------------------------------------------------------ 规则
    def _compile(self, patterns: list[str]) -> list[re.Pattern]:
        out: list[re.Pattern] = []
        for p in patterns:
            try:
                out.append(re.compile(p, re.IGNORECASE))
            except re.error as e:
                _log(f"规则非法，已跳过: {p} ({e})")
        return out

    def _load_rules(self) -> None:
        patterns: list[str] = list(DEFAULT_PASSTHROUGH)
        if RULES_FILE.exists():
            for line in RULES_FILE.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
        self.rules = self._compile(patterns)

        if PINNED_FILE.exists():
            for line in PINNED_FILE.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    self.pinned.add(line.lower())

        self.last_load = time.time()
        _log(f"规则已加载: 透传正则 {len(self.rules)} 条, 已学到 pinned 域名 {len(self.pinned)} 个")

    def _maybe_reload(self) -> None:
        if time.time() - self.last_load > RELOAD_INTERVAL:
            self._load_rules()

    def _maybe_dump(self) -> None:
        if time.time() - getattr(self, "_last_dump", 0.0) > 60:
            self._last_dump = time.time()
            self._dump_stats()

    # -------------------------------------------------------------- mitmproxy
    def load(self, loader=None) -> None:
        self._load_rules()

    def running(self) -> None:
        self.loaded = True
        _log("adaptive_tls 已就绪")

    def tls_clienthello(self, data: ClientHelloData) -> None:
        """决定这条连接：解密还是原样透传"""
        self._maybe_reload()
        self._maybe_dump()
        host = _host_of(data)
        if not host:
            return

        # 1) 学到的证书固定域名 -> 直接透传
        if host in self.pinned:
            data.ignore_connection = True
            return

        # 2) 内容/系统域名 -> 透传
        for rex in self.rules:
            if rex.search(host):
                data.ignore_connection = True
                return

        # 3) 其余（业务 API / 广告 API）-> 解密
        #    解密后 block_ads.py 才能看到 URL；若该域名进行证书固定，
        #    tls_failed_client 会把失败次数累加，达到阈值后自动降级为透传。
        st = self.stats.setdefault(host, [0, 0])
        st[0] += 1
        if ctx.options.verbosity > 1:
            _log(f"DECRYPT {host} (attempt={st[0]} fail={st[1]})")

    def tls_failed_client(self, data) -> None:
        """客户端 TLS 握手失败：证书固定 / 不信任 mitmproxy 根证书"""
        conn = getattr(data, "conn", None)
        host = (getattr(conn, "sni", "") or "").lower()
        if not host:
            addr = data.context.server.address if data.context.server else None
            host = str(addr[0]).lower() if addr else ""
        if not host or host in self.pinned:
            return
        st = self.stats.setdefault(host, [0, 0])
        st[1] += 1
        err = getattr(conn, "error", "") or ""
        _log(f"TLS-FAIL {host} (attempt={st[0]} fail={st[1]}) err={err[:120]}")
        # 明确的"不信任证书 / unknown ca"= 证书固定，立即判定，不必等累计
        explicit = (
            "does not trust the proxy's certificate" in err
            or "may not trust the proxy's certificate" in err
            or "unknown ca" in err
            or "bad certificate" in err
        )
        if explicit or st[1] >= self.PIN_THRESHOLD:
            self._mark_pinned(host)

    def _dump_stats(self) -> None:
        if not self.stats:
            return
        top = sorted(self.stats.items(), key=lambda kv: kv[1][1], reverse=True)[:10]
        _log("STATS " + ", ".join(f"{h}:{v[0]}/{v[1]}" for h, v in top))

    def _mark_pinned(self, host: str) -> None:
        if host in self.pinned:
            return
        self.pinned.add(host)
        try:
            PINNED_FILE.parent.mkdir(parents=True, exist_ok=True)
            with PINNED_FILE.open("a", encoding="utf-8") as f:
                f.write(f"{host}\n")
        except Exception:
            pass
        _log(f"PINNING-DETECTED {host} -> 改为透传")
        ctx.log.warn(f"[adaptive_tls] {host} 握手始终失败，判定启用证书固定，已自动降级为透传")

    def log(self, message: str, level: int = 0, exc_info=None) -> None:
        """从 mitmproxy 日志识别"客户端不信任我们的证书"= SSL Pinning"""
        if "Client TLS handshake failed" not in message:
            return
        markers = (
            "does not trust the proxy's certificate",
            "may not trust the proxy's certificate",
            "client disconnected during the handshake",
        )
        if not any(m in message for m in markers):
            return
        m = re.search(r"for ([A-Za-z0-9._-]+)(?::\d+)?", message)
        if not m:
            return
        host = m.group(1).lower()
        if host in self.pinned:
            return
        self.pinned.add(host)
        try:
            PINNED_FILE.parent.mkdir(parents=True, exist_ok=True)
            with PINNED_FILE.open("a", encoding="utf-8") as f:
                f.write(f"{host}\n")
        except Exception:
            pass
        _log(f"PINNING-DETECTED {host} -> 之后该域名改为透传（本条连接已失败，App 重试即恢复）")
        ctx.log.warn(f"[adaptive_tls] {host} 启用了证书固定，已自动降级为透传")


addons = [AdaptiveTLS()]
