# Android + Frida 去红果短剧广告 · 可执行清单

> 为什么必须换 Android：iOS 上红果的 feed 广告与正片共用 `api5-normal-lq.fqnovel.com` 的 JSON
> 和 `douyinpic` 图片 CDN，**两条链路的证书都是固化的**（实测含图片 CDN 也 pin），
> DNS 层只能"全封=转圈 / 全放=有广告"。Android 能破 pinning 看到 JSON，才能把广告条目**从数据里删掉**，
> 做到"视频正常 + 一条广告都没有"。

---

## 0. 目标与验收

| 验收项 | 标准 |
|---|---|
| 广告 | 连续下滑 10 屏、播放 1 小时，feed 内无广告卡、无开屏广告、无激励视频入口 |
| 播放 | 正片正常起播不转圈，进度拖动正常 |
| 功能 | 登录、书架、搜索、分享、会员购买入口正常 |
| 稳定 | 冷启动 3 次不闪退；钩子脚本自启生效 |

---

## 1. 前置条件

- 一台 Android 手机（Pixel 4a 以后 / 一加 / 小米可解 BL 的机型最省事），Android 12–14
- **一个小号**：风控风险自己承担，别用主账号
- 这台 Mac（AdGuard + mitmproxy 已在跑，`mitmproxy-ca-cert.pem` 已有）
- 工具：`adb`、`frida-tools`（pip）、`apkeep`（拉 APK）、可选 `objection`

```bash
brew install android-platform-tools
pip3 install frida-tools objection
brew install apkeep
```

---

## 2. 三条路线，先选一条

| 路线 | 前提 | 难度 | 说明 |
|---|---|---|---|
| **A. root + frida-server** | Magisk 可刷 | 中 | **推荐**。最稳定，不需要改 APK，不触发签名校验 |
| B. LSPatch + frida-gadget | 免 root | 中高 | 要重打包 APK 并重签名；红果若有签名校验/加固会闪退 |
| C. Magisk 模块注入 gadget | 需 root | 中 | 比 A 更隐蔽，脚本以系统级加载 |

下面按 **A 路线**写全流程，B/C 在第 8 节给差异点。

---

## 3. A 路线：设备准备

### 3.1 确认包名

```bash
adb shell pm list packages | grep -Ei "read|phoenix|novel|hongguo|shortplay"
```

红果短剧常见包名为 `com.phoenix.read`（番茄系"短剧"沿用的包名）。**以你设备上实测结果为准**，
后面所有命令里的 `PKG` 都替换成它：

```bash
export PKG=com.phoenix.read
```
（本机经验assume这个值，若 `pm list` 结果不同就换。）

### 3.2 装 frida-server（版本必须与 frida-tools 完全一致）

```bash
frida --version                       # 例如 16.5.6
# 从 https://github.com/frida/frida/releases 下 frida-server-<同版本>-android-arm64.xz
adb shell getprop ro.product.cpu.abi   # arm64-v8a → 用 android-arm64
adb push frida-server-16.5.6-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server &'"
frida-ps -U          # 能列出进程即为成功
```

### 3.3 把 mitmproxy CA 装成系统证书（Android 7+ 用户证书不被 App 信任）

```bash
cd /Users/51pwn/MyWork/AdGuardHome
HASH=$(openssl x509 -inform PEM -subject_hash_old -in certs-export/mitmproxy-ca-cert.pem | head -1)
cp certs-export/mitmproxy-ca-cert.pem ${HASH}.0
adb push ${HASH}.0 /data/local/tmp/${HASH}.0
adb shell "su -c 'mount -o rw,remount /system; cp /data/local/tmp/${HASH}.0 /system/etc/security/cacerts/; chmod 644 /system/etc/security/cacerts/${HASH}.0'"
```
Android 10+ 系统分区为动态分区，remount 可能失败 → 用 Magisk 模块
`AlwaysTrustUserCerts` / `magisk-cacerts` 把证书放进模块 overlay，更可靠。

### 3.4 网络指向

- **DNS**：安卓 Wi-Fi 高级设置 → DNS 改成 Mac 的 `192.168.0.135`（pf 已把 53 转到 AdGuard `8053`），
  这样 DNS 层规则继续生效；或直接用"私人 DNS"关闭（默认走路由器）。
- **代理**：Wi-Fi → 手动代理 → `192.168.0.135:8082`。
  ```bash
  adb shell settings put global http_proxy 192.168.0.135:8082
  ```

### 3.5 先确认"能不能解密"

打开红果翻几屏，然后在 Mac 上：

```bash
tail -20 mitmproxy/certs/urls.log      # 出现 api5-normal-lq.fqnovel.com 等即说明解密成功
docker compose logs mitmproxy | tail   # 有 CONNECT 172.16.x.x 的另一台客户端
```

如果只有 `CONNECT` 没有 URL，说明 pinning 没破 → 进第 4 节。

---

## 4. 破 SSL Pinning（`scripts/android/frida-unpin.js`）

项目里已放好脚本：`scripts/android/frida-unpin.js`。三种注入方式任选：

```bash
# 方式1：按包名自动注入（App 启动前挂上，最稳）
frida -U -f $PKG -l scripts/android/frida-unpin.js --no-pause

# 方式2：先启动 App，再 attach（会有前几秒漏抓）
frida -U -n 红果短剧 -l scripts/android/frida-unpin.js

# 方式3：objection 一键
objection -g $PKG explore
# 进去后执行  android sslpinning disable
```

脚本覆盖面（按字节系实际用到的实现排序）：

1. `javax.net.ssl.X509TrustManager` / `TrustManagerImpl.checkTrustedRecursive`（系统层绕过）
2. `SSLContext.init`（替换 TrustManager 为空实现）
3. OkHttp3 `CertificatePinner.check`
4. Cronet / `org.chromium.CronetClient`（字节常用）
5. Native BoringSSL：`SSL_CTX_set_verify`、`SSL_get_verify_result`（兜底）
6. HttpsURLConnection 的 `HostnameVerifier`

看到控制台打出 `[unpin] hooked ...` 且 `urls.log` 开始出现 `api5-normal-lq.fqnovel.com` 的路径，
即破 pinning 成功。

---

## 5. 找到广告字段（最关键的一步，别跳过）

1. 在 mitmweb（`http://127.0.0.1:8081`，密码 `mitmproxy`）里筛 `api5-normal-lq.fqnovel.com` 的 POST；
2. 找返回里带 `ad` 字样的条目，dump 一条**有广告**的响应和一条**纯内容**的响应做 diff；
3. 广告条目通常在这几个字段上不同（不同版本会变，务必以实测为准）：

```
"is_ad": true
"ad_info": { "ad_id", "creative_id", "log_extra", "click_url", ... }
"item_type": 广告类型枚举（比正常条目大很多或带 ad 前缀）
"raw_data" 里嵌 ad_raw_data
```

把这些字段存成一条"指纹"，写进第 6 节的过滤规则。

---

## 6. 剔除广告条目（`scripts/android/feed-filter.js`）

两种实现，**先试方案一**：

**方案一（推荐，响应体层）：** hook 网络库拿到响应文本，解析 JSON，把 `is_ad`/`ad_info` 的条目删掉再交给 App。

```bash
frida -U -f $PKG \
  -l scripts/android/frida-unpin.js \
  -l scripts/android/feed-filter.js --no-pause
```

脚本对 OkHttp 的 `ResponseBody.string()` / `Response.peekBody()`、以及 `HttpsURLConnection`
的输入流做包装，命中 feed 接口时过滤 JSON 数组元素；非 feed 接口原样放行。

**方案二（渲染层）：** 如果响应被压缩/加密（gzip + 自定义加密），改 hook 数据适配器的
`getItemCount()` / `getItemViewType()`，把广告位置返回成空视图。缺点是要定位混淆后的类名，随版本漂移。

---

## 7. 验证与回归

```bash
# 1) 钩子是否在
frida-ps -U | grep -i "红果\|phoenix"

# 2) 解密是否在
tail -f mitmproxy/certs/urls.log | grep fqnovel

# 3) 广告是否没了：连续下滑 10 屏 + 播放 20 分钟
# 4) 播放是否正常：起播 < 3s，拖动进度不卡死
# 5) 冷启动 3 次：确认脚本能自动挂上（用 --no-pause 或 Magisk 模块自启）
```

---

## 8. 免 root（路线 B）的差异点

```bash
# 1) 拉原包
apkeep -a $PKG -d apkpure ./apk
# 2) 用 LSPatch 重打包，注入 frida-gadget（选择 "本地模式"，配置 scripts/ 目录）
java -jar lspatch.jar ./apk/*.apk -m ./gadget/config.json -o patched.apk
# 3) 重签名并安装
apksigner sign --ks ~/.android/debug.keystore patched.apk
adb install -r patched.apk
```
风险：重打包会破坏签名 → 若 App 有签名校验（字节系多半有）+ 加固（乐盾/梆梆），会直接闪退，
需要先脱壳/去校验，成本远高于路线 A。**有 root 就别走这条。**

---

## 9. 风险与回滚

| 风险 | 表现 | 处置 |
|---|---|---|
| 签名校验 | 重打包后闪退 | 走 root 路线，不改 APK |
| 风控/封号 | 登录异常、内容受限 | 用小号；不要同时挂代理+改包 |
| 字段漂移 | 升级后广告回来 | 重新 diff 一次 JSON，改 `feed-filter.js` 的关键字 |
| 证书装错 | App 报网络错误 | 卸载 Magisk 证书模块，恢复系统证书 |

回滚：`frida-kill -U <pid>`，或卸载 Magisk 证书模块 + 关掉代理，App 立即恢复原状。

---

## 10. 与现有 macOS 方案的关系

- Android 设备**可以直接复用**这台 Mac 的 mitmproxy（证书已在 `certs-export/`），不用再搭一套；
- DNS 层规则（`scripts/policy.py`）继续对 Android 生效（把 Android 的 DNS 指向 `192.168.0.135`），
  等于"DNS 封广告 API + Frida 删 feed 广告"双保险；
- 纯 Frida 方案（hook 响应体）**不需要代理也能用**，代理只用于前期"看数据、找字段"。
