/*
 * frida-unpin.js —— 破 Android 端 SSL Pinning（针对字节系/TTNet/Cronet/OkHttp）
 *
 * 用法：
 *   frida -U -f com.phoenix.read -l scripts/android/frida-unpin.js --no-pause
 *   frida -U -n 红果短剧 -l scripts/android/frida-unpin.js
 *
 * 判定成功：控制台出现 [unpin] hooked ...，且 Mac 侧 urls.log 出现 api5-normal-lq.fqnovel.com 的路径。
 * 注意：只在本机自有设备、自有账号上使用；不要用于他人设备或绕过付费内容。
 */

'use strict';

const LOG = (m) => console.log('[unpin] ' + m);

function hookClass(name, impl) {
    try {
        const C = Java.use(name);
        impl(C);
        LOG('hooked ' + name);
    } catch (e) {
        LOG('skip ' + name + ' (' + e.message + ')');
    }
}

// ---------------------------------------------------------------- 1) 系统 TrustManager
hookClass('com.android.org.conscrypt.TrustManagerImpl', (TM) => {
    try {
        TM.checkTrustedRecursive.implementation = function () {
            return Java.use('java.util.ArrayList').$new();
        };
        LOG('TrustManagerImpl.checkTrustedRecursive -> 空信任链');
    } catch (e) {}
    try {
        TM.verifyChain.implementation = function (chain, anchors, host, clientAuth) {
            return chain;
        };
    } catch (e) {}
});

hookClass('javax.net.ssl.X509TrustManager', () => {}); // 触发类加载，便于下方替换

// ---------------------------------------------------------------- 2) SSLContext.init 换空 TrustManager
hookClass('javax.net.ssl.SSLContext', (SC) => {
    try {
        const X509TM = Java.use('javax.net.ssl.X509TrustManager');
        const TMImpl = Java.registerClass({
            name: 'com.frida.EmptyTrustManager' + Math.floor(Math.random() * 1e6),
            implements: [X509TM],
            methods: {
                checkClientTrusted: function () {},
                checkServerTrusted: function () {},
                getAcceptedIssuers: function () { return []; },
            },
        });
        const init = SC.init.overload(
            '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom'
        );
        init.implementation = function (km, tm, sr) {
            LOG('SSLContext.init -> 注入空 TrustManager');
            return init.call(this, km, [TMImpl.$new()], sr);
        };
    } catch (e) { LOG('SSLContext.init 失败: ' + e.message); }
});

// ---------------------------------------------------------------- 3) OkHttp CertificatePinner
hookClass('okhttp3.CertificatePinner', (CP) => {
    try {
        CP.check.overload('java.lang.String', 'java.util.List').implementation = function () {
            LOG('CertificatePinner.check 跳过');
        };
    } catch (e) {}
    try {
        CP.check.overload('okhttp3.CertificatePinner$Factory').implementation = function () {
            LOG('CertificatePinner.check(Factory) 跳过');
        };
    } catch (e) {}
});

// ---------------------------------------------------------------- 4) HostnameVerifier
hookClass('javax.net.ssl.HttpsURLConnection', (HC) => {
    try {
        HC.setDefaultHostnameVerifier.implementation = function (v) {
            LOG('HttpsURLConnection.setDefaultHostnameVerifier 跳过');
        };
    } catch (e) {}
});

// ---------------------------------------------------------------- 5) Native BoringSSL（兜底）
// 字节自研网络库常把校验放在 native 层，这里直接把校验结果改成 0(=X509_V_OK)
function hookNative() {
    const names = ['SSL_get_verify_result', 'X509_verify_cert'];
    names.forEach((n) => {
        const p = Module.findExportByName(null, n);
        if (!p) return;
        try {
            Interceptor.attach(p, {
                onLeave(retval) {
                    retval.replace(0); // 0 = X509_V_OK
                },
            });
            LOG('native ' + n + ' -> 恒返回 0');
        } catch (e) { LOG('native ' + n + ' 挂载失败: ' + e.message); }
    });

    const setVerify = Module.findExportByName(null, 'SSL_CTX_set_verify');
    if (setVerify) {
        try {
            Interceptor.attach(setVerify, {
                onEnter(args) { args[1] = ptr(0); /* SSL_VERIFY_NONE */ },
            });
            LOG('native SSL_CTX_set_verify -> SSL_VERIFY_NONE');
        } catch (e) {}
    }
}

setTimeout(hookNative, 0);

LOG('加载完成。若仍有 TLS 失败，把控制台的 [unpin] 输出和 App 的类名一起发出来迭代。');
