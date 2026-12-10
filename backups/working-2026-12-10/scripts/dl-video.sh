#!/usr/bin/env bash
# dl-video.sh —— 按日志里的视频地址下载到本地，并补齐「URL / 文件名」索引
#
# 用途：把 capture-video-url.js 在设备上记录的地址取回并下载。
#       也可以在 Mac 上直接给一个 URL 用。
#
# 用法：
#   ./scripts/dl-video.sh                          # 从设备拉 redguo-videos.tsv 并下载全部未下载项
#   ./scripts/dl-video.sh <url> [文件名]            # 直接下载单个
#
# 输出：
#   captures/videos/<时间>_<文件名>
#   captures/videos/index.tsv   每行：时间 / URL / 文件名 / 大小 / 主机 / 类型
set -uo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$PROJECT_DIR/captures/videos"
INDEX="$OUT_DIR/index.tsv"
DEV_LOG="${DEV_LOG:-/sdcard/redguo-videos.tsv}"
LOCAL_LOG="$OUT_DIR/redguo-videos.tsv"

mkdir -p "$OUT_DIR"
touch "$INDEX"

log_index() {  # 时间 url 文件名 大小 主机 类型
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" "$2" "$3" "$4" "$5" >> "$INDEX"
}

fetch_one() {   # url 文件名
    local url="$1" name="$2"
    [[ -z "$url" ]] && return 1
    local host; host="$(printf '%s' "$url" | awk -F/ '{print $3}')"
    local stamp; stamp="$(date '+%Y%m%d-%H%M%S')"
    local target="$OUT_DIR/${stamp}_${name}"
    echo "↓ $name"
    # -q 屏蔽 ~/.curlrc；--fail 防止把错误页存成视频；Range 不传，整段下载
    if curl -q --fail -L --retry 2 -m 600 -o "$target" "$url"; then
        local size; size="$(stat -f%z "$target" 2>/dev/null || echo 0)"
        log_index "$url" "$(basename "$target")" "$size" "$host" "video"
        echo "  ✓ $(basename "$target")  ${size} 字节"
    else
        rm -f "$target"
        echo "  ✗ 下载失败（地址可能已过期，签名 URL 通常几十分钟失效）"
        return 1
    fi
}

# --- 模式一：直接给 URL ---
if [[ $# -ge 1 ]]; then
    name="${2:-$(basename "${1%%\?*}")}"
    fetch_one "$1" "$name"
    exit $?
fi

# --- 模式二：从设备取日志后批量下载 ---
if command -v adb >/dev/null 2>&1 && adb get-state >/dev/null 2>&1; then
    adb pull "$DEV_LOG" "$LOCAL_LOG" >/dev/null 2>&1 && echo "已拉取设备日志 → $LOCAL_LOG"
fi

if [[ ! -s "$LOCAL_LOG" ]]; then
    echo "没有 ${LOCAL_LOG}。先在 Android 上跑 capture-video-url.js，或用 ${0} <url> 直接下载。"
    exit 1
fi

# 只下载还没成功下载过的 URL（用索引做去重）
done_file="$OUT_DIR/.done-urls"
grep -v '^#' "$LOCAL_LOG" | while IFS=$'\t' read -r _t url name; do
    [[ -z "${url:-}" ]] && continue
    if [[ -f "$done_file" ]] && grep -qxF "$url" "$done_file"; then
        continue
    fi
    fetch_one "$url" "${name:-video.mp4}" && echo "$url" >> "$done_file"
done

echo
echo "索引: $INDEX （$(wc -l < "$INDEX" | tr -d ' ') 行）"
