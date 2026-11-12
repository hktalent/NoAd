/*
 * capture-video-url.js —— 从解密后的 JSON 里提取"正在播放的视频地址"，写入日志
 *
 * 为什么需要它：iOS 上视频走 QUIC + 证书固定，代理完全看不到；
 * Android 破 pinning 后（先加载 frida-unpin.js），视频清单/播放地址就在 feed JSON 里，
 * 本脚本把 (url, 建议文件名) 追加写进设备上的日志，再回 Mac 下载。
 *
 * 用法：
 *   frida -U -f com.phoenix.read \
 *     -l scripts/android/frida-unpin.js \
 *     -l scripts/android/capture-video-url.js --no-pause
 *
 * 输出：/sdcard/redguo-videos.tsv   每行：时间 \t url \t 建议文件名
 * 取回：adb pull /sdcard/redguo-videos.tsv
 */

'use strict';

const LOG = (m) => console.log('[cap-url] ' + m);
const OUT = '/sdcard/redguo-videos.tsv';

// 视频地址可能出现的字段名（字节系常见）
const URL_KEYS = [
    'main_url', 'backup_url', 'play_url', 'video_url', 'url_list',
    'play_addr', 'play_addr_h264', 'play_addr_265', 'download_addr',
    'h264_url', 'h265_url', 'mp4_url', 'playApi', 'src_url',
];

const seen = {};

function nowStr() {
    const d = new Date();
    const p = (n) => (n < 10 ? '0' + n : '' + n);
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
        ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function append(line) {
    try {
        const f = new File(OUT, 'a');
        f.write(line + '\n');
        f.flush();
        f.close();
        return true;
    } catch (e) {
        LOG('写日志失败: ' + e.message);
        return false;
    }
}

function looksVideo(u) {
    return typeof u === 'string' && /^https?:\/\/.+\.(mp4|m3u8|m4v|ts)(\?|$)/i.test(u);
}

function nameFor(u) {
    try {
        const path = u.split('?')[0].split('#')[0];
        const base = path.substring(path.lastIndexOf('/') + 1) || 'video.mp4';
        return base.replace(/[^\w.\-]/g, '_');
    } catch (e) { return 'video.mp4'; }
}

function walk(node, depth) {
    if (!node || depth > 12) return;
    if (Array.isArray(node)) {
        for (const x of node) walk(x, depth + 1);
        return;
    }
    if (typeof node !== 'object') return;

    for (const k of Object.keys(node)) {
        const v = node[k];
        if (URL_KEYS.indexOf(k) >= 0) {
            const cands = Array.isArray(v) ? v : [v];
            for (const c of cands) {
                if (looksVideo(c) && !seen[c]) {
                    seen[c] = 1;
                    const line = nowStr() + '\t' + c + '\t' + nameFor(c);
                    if (append(line)) LOG('记录视频地址 ' + nameFor(c));
                }
            }
        }
        // url_list 有时是对象或嵌套
        walk(v, depth + 1);
    }
}

function handleText(t) {
    if (!t || t.length < 300) return t;
    if (!/"(url_list|play_addr|main_url|play_url|video_url)"/.test(t)) return t;
    let obj;
    try { obj = JSON.parse(t); } catch (e) { return t; }
    walk(obj, 0);
    return t;   // 只旁路提取，不修改响应
}

function hook() {
    ['okhttp3.ResponseBody', 'okhttp3.internal.http.RealResponseBody'].forEach((cls) => {
        try {
            const C = Java.use(cls);
            C.string.overload().implementation = function () {
                const raw = this.string();
                try { return handleText(raw); } catch (e) { return raw; }
            };
            LOG('hooked ' + cls + '.string()');
        } catch (e) { LOG('skip ' + cls); }
    });
}

Java.perform(hook);
LOG('就绪。输出文件 ' + OUT + '（用 adb pull 取回）');
