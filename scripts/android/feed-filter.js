/*
 * feed-filter.js —— 从信息流 JSON 里剔除广告条目（Android 端，配合 frida-unpin.js 使用）
 *
 * 用法：
 *   frida -U -f com.phoenix.read \
 *     -l scripts/android/frida-unpin.js \
 *     -l scripts/android/feed-filter.js --no-pause
 *
 * 原理：hook OkHttp 的响应体读取方法，拿到明文 JSON 后：
 *   - 只处理"看起来像 feed"的 JSON（含 item_list / aweme_list / cells 等键）
 *   - 递归删除带 is_ad / ad_info / ad_raw_data 的数组元素
 *   - 其余接口原样返回，不动
 *
 * 调优：先用 mitmweb 抓一条有广告的响应，确认字段名，改下面的 AD_KEYS / FEED_KEYS。
 */

'use strict';

const LOG = (m) => console.log('[feed-filter] ' + m);

const AD_KEYS = ['is_ad', 'ad_info', 'ad_raw_data', 'ad_id', 'creative_id', 'log_extra_ad'];
const FEED_KEYS = ['item_list', 'aweme_list', 'cells', 'data', 'feed', 'items'];

let removed = 0;

function looksLikeFeed(obj) {
    if (!obj || typeof obj !== 'object') return false;
    const keys = Object.keys(obj);
    return FEED_KEYS.some((k) => keys.includes(k)) && keys.length > 0;
}

function isAd(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    for (const k of AD_KEYS) {
        const v = obj[k];
        if (v === true || v === 1) return true;
        if (v && typeof v === 'object') return true;
        if (typeof v === 'string' && v.length > 0 && k === 'ad_id') return true;
    }
    return false;
}

// 递归过滤：删掉数组中"广告"的元素，删掉对象里的广告字段
function scrub(node) {
    if (Array.isArray(node)) {
        const kept = [];
        for (const el of node) {
            if (isAd(el)) { removed++; continue; }
            kept.push(scrub(el));
        }
        return kept;
    }
    if (node && typeof node === 'object') {
        for (const k of Object.keys(node)) {
            if (AD_KEYS.includes(k)) { delete node[k]; continue; }
            node[k] = scrub(node[k]);
        }
        return node;
    }
    return node;
}

function filterText(text) {
    if (!text || text.length < 200) return text;
    if (!/"(item_list|aweme_list|cells)"/.test(text)) return text;
    if (!/"(is_ad|ad_info|ad_raw_data|ad_id)"/.test(text)) return text;
    let obj;
    try { obj = JSON.parse(text); } catch (e) { return text; }
    if (!looksLikeFeed(obj)) return text;
    const before = removed;
    const out = scrub(obj);
    if (removed > before) {
        LOG(`过滤 ad 条目 ${removed - before} 个（累计 ${removed}）`);
        try { return JSON.stringify(out); } catch (e) { return text; }
    }
    return text;
}

// ---------------------------------------------------------------- OkHttp 3/4
function hookOkHttp() {
    ['okhttp3.ResponseBody', 'okhttp3.internal.http.RealResponseBody'].forEach((cls) => {
        try {
            const C = Java.use(cls);
            C.string.overload().implementation = function () {
                const raw = this.string();
                try { return filterText(raw); } catch (e) { return raw; }
            };
            LOG('hooked ' + cls + '.string()');
        } catch (e) {
            LOG('skip ' + cls + ': ' + e.message);
        }
    });

    // 有些网络库走 bytes()/byteStream()，byteStream 不能直接改，只做提示
    try {
        const C = Java.use('okhttp3.ResponseBody');
        const bs = C.byteStream;
        bs.overload().implementation = function () {
            return bs.call(this);
        };
    } catch (e) {}
}

// ---------------------------------------------------------------- HttpsURLConnection
function hookUrlConnection() {
    try {
        const C = Java.use('java.net.URL');
        const openConn = C.openConnection.overload();
        openConn.implementation = function () {
            const conn = openConn.call(this);
            try {
                const HUC = Java.use('javax.net.ssl.HttpsURLConnection');
                const InputStream = Java.use('java.io.InputStream');
                return conn;
            } catch (e) { return conn; }
        };
    } catch (e) {}
}

function main() {
    LOG('加载完成，AD_KEYS=' + AD_KEYS.join(','));
    hookOkHttp();
    LOG('提示：若广告仍在，说明该版本走 native 网络库（TTNet），需要改 hook 点，把 mitmweb 里那条响应发出来迭代。');
}

Java.perform(main);
