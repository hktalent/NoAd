"""
save_video.py —— 自动把被代理解密的视频/视频清单落盘，并记录「URL + 文件名」到日志

⚠️ 前提（务必先读）：
    本脚本只能保存**代理解密得到明文**的视频流。红果短剧在 iOS 上的视频域名
    （v3/v6-reading.qznovelvod.com 等）是**证书固定**的，且实测播放时根本不产生
    CONNECT（走 QUIC/UDP 443，HTTP 代理看不到），所以 iOS 上本脚本不会触发。
    它真正生效的场景是：
      · 换了未做证书固定的 App / 网页视频；
      · 或者 Android 端用 Frida 破 pinning ＋ 走本代理（见 docs/android-frida-plan.md）。

输出：
    /home/mitmproxy/captures/videos/<时间>_<host>_<名>.mp4
    /home/mitmproxy/captures/videos/index.tsv  ← 每行：时间 / URL / 文件名 / 大小 / 主机 / 类型

环境变量：
    VIDEO_DIR   落盘目录，默认 /home/mitmproxy/captures/videos
    VIDEO_INDEX 索引文件，默认 $VIDEO_DIR/index.tsv
"""

import os
import re
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

from mitmproxy import ctx, http

VIDEO_DIR = Path(os.environ.get("VIDEO_DIR", "/home/mitmproxy/captures/videos"))
INDEX = Path(os.environ.get("VIDEO_INDEX", str(VIDEO_DIR / "index.tsv")))

# 路径后缀 & Content-Type 双重判定
VIDEO_EXT = (".mp4", ".m4v", ".mov", ".flv", ".ts", ".m4s", ".mkv", ".webm")
PLAYLIST_EXT = (".m3u8", ".mpd")
VIDEO_CT_PREFIX = ("video/", "application/vnd.apple.mpegurl", "application/x-mpegurl", "application/dash+xml")

# 只在这些主机上工作，减少噪音（可按需扩展）
HOST_HINT = re.compile(
    r"(vod|video|m3u8|mp4|byteimg|douyinpic|fqnovel|bytegecko|hznovel|qznovel)", re.I
)

_saved: set[str] = set()


def _safe(name: str, limit: int = 80) -> str:
    name = unquote(name)
    name = re.sub(r"[^\w.\-]+", "_", name)
    return name[:limit] or "video"


def _is_media(flow: http.HTTPFlow) -> tuple[bool, str]:
    """返回 (是否媒体, 扩展名)"""
    if not flow.response:
        return False, ""
    path = urlparse(flow.request.pretty_url).path.lower()
    ct = flow.response.headers.get("content-type", "").lower()
    if path.endswith(PLAYLIST_EXT) or "mpegurl" in ct or "dash+xml" in ct:
        return True, (".m3u8" if "m3u8" in path or "mpegurl" in ct else ".mpd")
    if path.endswith(VIDEO_EXT):
        return True, os.path.splitext(path)[1]
    if ct.startswith(VIDEO_CT_PREFIX):
        return True, ".mp4"
    return False, ""


def _append_index(row: list[str]) -> None:
    INDEX.parent.mkdir(parents=True, exist_ok=True)
    with INDEX.open("a", encoding="utf-8") as f:
        f.write("\t".join(row) + "\n")


def response(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host.lower()
    if not HOST_HINT.search(host):
        return

    ok, ext = _is_media(flow)
    if not ok:
        return

    url = flow.request.pretty_url
    if url in _saved:                       # 同一 URL 的 Range 重试只存一次
        return

    VIDEO_DIR.mkdir(parents=True, exist_ok=True)
    base = _safe(os.path.basename(urlparse(url).path) or "video")
    if not base.lower().endswith(ext):
        base += ext
    fname = f"{time.strftime('%Y%m%d-%H%M%S')}_{_safe(host, 40)}_{base}"
    path = VIDEO_DIR / fname
    _saved.add(url)

    ct = flow.response.headers.get("content-type", "")
    # 先记一行（大小在写完后再补，用 streaming 计数）
    counter = {"n": 0}
    fh = path.open("wb")

    def writer(chunks):
        try:
            for chunk in chunks:
                fh.write(chunk)
                counter["n"] += len(chunk)
                yield chunk
        finally:
            fh.close()
            _append_index([
                time.strftime("%Y-%m-%d %H:%M:%S"),
                url,
                fname,
                str(counter["n"]),
                host,
                ct or "-",
            ])
            ctx.log.info(f"[save_video] 已保存 {fname} ({counter['n']} 字节)")

    flow.response.stream = writer


def load(loader) -> None:
    VIDEO_DIR.mkdir(parents=True, exist_ok=True)
    ctx.log.info(f"[save_video] 就绪，落盘目录 {VIDEO_DIR}，索引 {INDEX}")
    ctx.log.warn("[save_video] 提醒：证书固定/passthrough 的域名不会被保存（iOS 红果视频即属此类）")
