# AdGuardHome + mitmproxy 广告过滤方案（方案 C）

> 过滤网络广告，**重点拦截"红果短剧"App 内广告**。
> 采用 **DNS 层过滤（AdGuardHome）+ HTTPS 中间人代理（mitmproxy）** 双层方案，
> 弥补纯 DNS 过滤对加密广告流量无能为力的缺陷。

---

## 0. 当前可用基线（2026-12-10 实测可播放）

> 📌 **改任何配置前先读 [`docs/CONFIG-SNAPSHOT-2026-12-10.md`](docs/CONFIG-SNAPSHOT-2026-12-10.md)**，
> 里面是逐条核对过的"已知可用"参数、必须放行/必须拦截的域名清单、9 个已踩过的坑，
> 以及 60 秒排查顺序。git 标签：`working-2026-12-10`。
>
> - 域名 → 用途 → 当前 IP：`config/hongguo-domains.tsv`（刷新：`python3 scripts/snapshot-domains.py`）
> - 整包备份/回滚：`./scripts/snapshot.sh [标签]` → `backups/<标签>.tar.gz`
> - 一键体检：`./scripts/verify.sh`
>
> 三条铁律：`AdGuard ratelimit` 必须为 `0`；mitmproxy 容器的 `dns` 只能有 `172.20.0.2`；
> 策略档必须停在 `stable`（`stable-exp`/`strict` 会封 `webcast*` 播放链路 → 点播放一直转圈）。

---

## 一、方案架构

> ⚠️ **2026-11-14 复测必读**：本次发现系统"完全没拦到"的直接原因是
> **AdGuardHome 因静态 IP 被 mitmproxy 抢占而启动失败，静默宕机 6 小时**
> （`Address already in use`，`restart: unless-stopped` 对创建期失败无效）。
> 已修复并新增 `scripts/watchdog.sh`（每 60 秒探测实际拦截效果，异常自动复活）。
> 完整分析见 [`docs/analysis-2026-11-14.md`](docs/analysis-2026-11-14.md)，
> 一条命令自检：`./scripts/verify.sh`。
>
> ⚠️ **2026-12-08 补修（下午）**：崩溃重启后红果"打不开视频"，查出三个原因：
> ① `block_ads.py` 对所有广告域名返 403 断隧道，App 判定"广告加载失败→播放失败"；
> ② `adaptive_tls.py` 读已废弃的 `options.verbosity`，每次 TLS 握手都抛异常；
> ③ AdGuardHome 上游混着 100% 超时的 `223.5.5.5`/`119.29.29.29`（每次卡 20 秒）。
> 已改为**代理层默认全透传（只硬拒遥测）+ DNS 层主力拦截**，并把手机 DNS
> 用 pf **强制**掰到 AdGuard（`sudo ./scripts/pf-hijack-dns.sh auto`）。
> 详见 `docs/analysis-2026-11-14.md` 第十节。
>
> ⚠️ **2026-12-08 补修（上午）**：pf 转发这条路**从建立起就没生效过** ——
> `/etc/pf.conf` 缺 `rdr-anchor "adguard"` 引用（anchor 不被引用 = 规则凭空丢弃，
> 命令不报错、端口不转发），叠加 rdr 规则位置非法、缺 `lo0` 规则、
> 重启后 pf 默认 Disabled 三个坑。现在统一用 `sudo ./scripts/pf-install.sh` 安装，
> 装完 `./scripts/start.sh` 的 [4/4] 会实测 53 口是否真的在转发。

```
┌─────────────────────────────────────────────────────────────┐
│                        你的设备                               │
│  (手机 / 电脑)                                                │
│   ① DNS 指向 AdGuardHome (53 端口，标准端口)                  │
│   ② HTTP/HTTPS 代理指向 mitmproxy (8082 端口)                 │
└───────────────────┬─────────────────────┬───────────────────┘
                    │ DNS 查询             │ 代理请求
                    ▼                     ▼
        ┌───────────────────┐   ┌───────────────────────┐
        │   AdGuardHome     │   │      mitmproxy         │
        │  (DNS 广告过滤)    │   │  (HTTPS 中间人)         │
        │                   │   │                        │
        │ 拦截广告域名解析   │   │ 解密 HTTPS，按规则拦截  │
        │ 返回 NXDOMAIN     │   │ 广告接口返回 204 空响应 │
        └────────┬──────────┘   └───────────┬───────────┘
                 │                           │
                 └───────────┬───────────────┘
                             ▼
                      真实上游 DNS
            (AdGuard DNS / 阿里 DoH / ...)
```

**双层拦截逻辑：**

| 层级 | 工具 | 拦截方式 | 优势 | 局限 |
|------|------|----------|------|------|
| L1 | AdGuardHome | DNS 解析阶段拦截广告域名 | 全屋生效，无需客户端配置 | 无法处理 DoH/IP 直连/加密广告 |
| L2 | mitmproxy | 解密 HTTPS 流量，按 URL 规则拦截 | 精准拦截 App 内广告接口 | 需安装根证书，SSL Pinning 的 App 无效 |

---

## 二、目录结构

```
AdGuardHome/
├── docker-compose.yml              # 服务编排（AdGuardHome + mitmproxy）
├── adguard/
│   ├── conf/
│   │   └── AdGuardHome.yaml        # AdGuardHome 预配置文件（账号/规则/上游DNS）
│   └── work/                       # AdGuardHome 数据（持久化）
├── mitmproxy/
│   ├── scripts/
│   │   └── block_ads.py            # 广告拦截核心脚本
│   ├── rules/
│   │   └── hongguo-blocklist.txt   # 红果短剧 & 国内广告黑名单
│   └── certs/                      # mitmproxy 根证书（自动生成）
├── pf/
│   └── adguard.anchor              # pf 端口转发规则（53 → 8053）
├── certs-export/                   # 导出的证书（供设备安装）
├── scripts/
│   ├── init.sh                     # 环境初始化 & 前置检查
│   ├── start.sh                    # 启动服务
│   ├── stop.sh                     # 停止服务
│   ├── status.sh                   # 查看状态 & 拦截日志
│   ├── export-cert.sh              # 导出 mitmproxy 根证书
│   ├── pf-enable.sh                # 启用 pf 端口转发
│   └── pf-disable.sh               # 关闭 pf 端口转发
└── README.md
```

---

## 三、快速开始

### 0. 前置要求

- macOS（已在 macOS 上验证）
- [Docker Desktop](https://www.docker.com/products/docker-desktop) 已安装并启动
- 至少 1GB 可用磁盘空间

### 1. 初始化检查

```bash
cd /Users/51pwn/MyWork/AdGuardHome
./scripts/init.sh
```

脚本会检查 Docker、端口 53 占用等。若端口 53 被占用，见下方「常见问题」。

### 2. 启动服务

```bash
./scripts/start.sh
```

启动后两个容器运行：

- **AdGuardHome** Web UI: http://localhost:3001
- **AdGuardHome** DNS: 容器内 53 → 宿主机 8053（通过 pf 转发到标准 53）
- **mitmproxy** 代理: `http://localhost:8082`
- **mitmproxy** Web UI: http://localhost:8081 （密码: `mitmproxy`，或直接访问 `http://localhost:8081/?token=mitmproxy`）

> ⚠️ **macOS mDNSResponder 无法停止**：现代 macOS 的 SIP 保护机制不允许停止
> `mDNSResponder`（执行 `launchctl unload` 会报 `Input/output error`）。
> 本项目采用 **pf 端口转发方案**：保留 mDNSResponder（Bonjour/AirDrop 正常），
> 用 pf 将局域网发往 Mac 53 端口的 DNS 请求转发到 AdGuardHome(8053)。
> 详见下方「pf 端口转发配置」。

### 3. 配置 pf 端口转发（让手机用标准 53 端口访问 DNS）

```bash
sudo ./scripts/pf-install.sh      # 一次性安装（会提示输入密码）
```

该脚本会：
1. 把 anchor 装到 `/etc/pf.anchors/adguard`
2. 在 `/etc/pf.conf` 里插入 `rdr-anchor "adguard"` 引用段（**这一步是关键**，见下方警告）
3. 语法自检 → 重载 pf → 启用 pf
4. 装 LaunchDaemon `com.51pwn.adguard.pf`，保证重启后 pf 仍是 enabled
5. 用局域网 IP 实测 53 口：内容域名要能解析、广告域名要返回 `0.0.0.0`

> 关闭/卸载：`sudo ./scripts/pf-install.sh --remove`

> ⚠️ **2026-12-08 修掉的历史坑（"pf 已加载但 53 仍不通"）**
> 旧版 `pf-enable.sh` 只执行 `pfctl -a adguard -f pf/adguard.anchor`，
> 但 `/etc/pf.conf` 里**从来没有** `rdr-anchor "adguard"` 这段引用。
> pf 的 anchor 只有在规则集里被引用才会被评估，否则规则等于凭空丢弃：
> 命令返回成功、`pfctl` 也不报错，但 53 端口一次都不转发 → 手机 DNS 全部超时。
> 另外两个坑一并修了：
> - 直接 `append` 到 `/etc/pf.conf` 末尾会报
>   `Rules must be in order: options, normalization, queueing, translation, filtering`
>   （`rdr-anchor` 属 translation 段，必须插在 filtering 段之前）
> - 只有 `en0` 规则时，本机访问自己的局域网 IP（走 `lo0`）不生效，自检永远测不通 →
>   已补 `lo0` 两条
>
> macOS 重启后 pf 默认是 **Disabled**（`/etc/pf.conf` 注释里明说
> "PF will not be automatically enabled"），所以必须有 LaunchDaemon 执行 `pfctl -e`，
> 否则规则重新加载了也不生效。

> ⚠️ **Mac 自身不经过 AdGuardHome 过滤**：Mac 的 DNS 仍是公共 DNS，
> 仅局域网设备（手机等）走 AdGuardHome。

> ℹ️ `IP:8053` 从局域网直连在某些 macOS 上会被 docker-proxy 的 IPv6 通配监听吃掉
> （TCP 能建连但不回包）。这不影响手机——手机走标准 53 转发。
> `8053` 只作为 `127.0.0.1` 的本机调试端口。

### 4. AdGuardHome 已预配置完成

AdGuardHome 已通过配置文件预初始化，无需手动走安装向导。登录信息：

| 项目 | 值 |
|------|-----|
| Web UI | http://localhost:3001 |
| 用户名 | `admin` |
| 密码 | `admin123` |

**已配置的上游 DNS**（国内可用）：
- `https://dns.alidns.com/dns-query`（阿里 DoH）
- `223.5.5.5`（阿里 DNS）
- `119.29.29.29`（DNSPod）

**已订阅的过滤规则**（6 个源 + 自定义，共约 52.8 万条）：

| 规则源 | 条数 | 覆盖范围 |
|--------|------|----------|
| anti-AD | 96,292 | 中文广告最全：国产 App、视频网站、挂马 |
| AdGuard DNS filter | 190,056 | 全球广告网络：Google、Facebook、Criteo 等 |
| AdRules 大圣净化 | 136,189 | 中文聚合规则（合并多个中文源） |
| hagezi Pro Mini | 102,624 | 全球广告/跟踪器/恶意域名 |
| 乘风广告过滤规则(cjx) | 1,820 | 国内网站弹窗/骚扰类补充 |
| AWAvenue 秋风广告规则 | 976 | **国产 App 广告 SDK 专杀**（字节、腾讯、阿里、百度、京东、快手等联盟） |
| 用户自定义规则 | 40+ | 红果短剧专项 + 拼多多全系封禁 |

> 所有订阅源均走 **jsdelivr CDN**（raw.githubusercontent.com 被墙），每 24 小时自动更新。
> HalfLife 规则源已失效（GitHub 仓库迁移/删除），改用乘风规则补充。
> 如需添加更多规则：Web UI → 过滤器 → DNS 封锁列表 → 添加封锁列表

**主要广告厂商覆盖情况**：

| 厂商 | 覆盖方式 |
|------|----------|
| 字节系（穿山甲/groMore/电商） | AWAvenue + 自定义（`pangolin`、`ecombdimg`、`ad.toutiao.com`） |
| 拼多多/Temu | 自定义全系封禁 11 个域名（见 5.4 节） |
| 腾讯广告（优量汇 gdt.qq.com） | 自定义 + 各订阅源 |
| 阿里/百度/京东联盟 | anti-AD + AWAvenue + AdRules |
| Google/Facebook 系 | AdGuard DNS filter + hagezi |
| 数据埋点（友盟、CNZZ、TalkingData） | 自定义 + hagezi |

> 如需修改密码：Web UI → 设置 → 常规设置 → 用户设置

### 5. 导出 mitmproxy 根证书

```bash
./scripts/export-cert.sh
```

证书会导出到 `certs-export/` 目录，包含 `.pem`、`.cer`、`.p12` 格式。

---

## 四、设备配置

### 4.1 macOS 本机

**DNS 配置：**

执行 `./scripts/pf-enable.sh` 后，Mac 自身 DNS 自动设为公共 DNS（`223.5.5.5`, `119.29.29.29`），
Mac 上网不受 AdGuardHome 影响。仅局域网设备（手机等）的 DNS 请求经 pf 转发到 AdGuardHome。

> 若需 Mac 自身也走 AdGuardHome 过滤，可手动设置系统 DNS 为 `127.0.0.1`，
> 但需确保有服务监听 53 端口（macOS pf 对 lo0 转发不可靠，不推荐）。

**mitmproxy 根证书安装：**

1. 双击 `certs-export/mitmproxy-ca-cert.pem`
2. 打开「钥匙串访问」→ 找到 `mitmproxy` 证书
3. 双击 → 信任 → 「使用此证书时」选择「始终信任」

**系统代理配置（可选，让本机 HTTP 流量走 mitmproxy）：**

1. 系统设置 → 网络 → 详细信息 → 代理
2. 勾选「网页代理(HTTP)」和「安全网页代理(HTTPS)」
3. 服务器填 `127.0.0.1`，端口 `8082`

> 注意：macOS 本机流量可能因 App Store 等系统服务使用证书绑定而无法解密，属正常现象。

### 4.2 iOS（iPhone / iPad）

确保手机与 Mac 在同一局域网。**不要手抄旧教程里的 IP**：Mac 走 DHCP，地址会漂
（本项目实测从 `192.168.0.128` 漂到 `192.168.0.135`，手机里配的旧地址会让整个链路直接失效）。
启动脚本会打印当前该填的地址：

```bash
./scripts/start.sh          # 末尾「手机端要填的地址」一节
./scripts/doctor.sh         # 有 IP 漂移会直接告警
```

下文用 `<MacIP>` 表示脚本打印出来的局域网 IP。

**a. 配置 DNS（只填一条）：**

1. 设置 → Wi-Fi → 点击当前 Wi-Fi 的 ⓘ
2. 配置 DNS → 手动 → 添加服务器：`<MacIP>`
3. 删除其他所有 DNS 服务器（只保留这一条，否则广告请求可能绕过过滤）
4. 存储

> ✅ AdGuardHome 通过 pf 转发监听标准 53 端口，iOS 直接使用 Mac IP 即可，**无需安装任何 App**。
> ⚠️ pf 转发在 Mac 重启后会丢失，`./scripts/start.sh` 会自动重新加载；核对用 `./scripts/doctor.sh`。

**b. 配置 HTTP 代理（用于拦截 App 内嵌广告，推荐开启）：**

1. 设置 → Wi-Fi → 当前 Wi-Fi ⓘ → 配置代理 → 手动
2. 服务器：`<MacIP>`，端口：`8082`
3. 存储

> ✅ 红果短剧等字节系 App 的 SSL Pinning 采用「自适应解密 + 自动回退」：
> 内容/媒体 CDN 按 `mitmproxy/rules/passthrough-hosts.txt` 透传，
> 业务 API 尝试解密，一旦检测到客户端拒绝证书就登记到 `mitmproxy/certs/pinned-hosts.txt`
> 并永久透传。详见 5.2 节。


**c. 下载 mitmproxy 根证书：**

1. 手机 Safari 浏览器访问 `http://mitm.it`
2. 点击「Apple」图标下载证书描述文件
3. 弹出「下载配置描述文件」时点允许

**d. 安装并信任证书：**

1. 设置 → 通用 → **VPN 与设备管理** → 点击「mitmproxy」描述文件 → 安装（输入锁屏密码）
2. 设置 → 通用 → 关于本机 → 滑到底 → **证书信任设置** → 开启「mitmproxy」完全信任

> ⚠️ 第 2 步「证书信任设置」是关键，不开启的话 HTTPS 流量无法解密，App 会连不上网。

### 4.3 Android

**DNS 配置：**

- **方法一（推荐）**：Wi-Fi 高级设置 → IP 设置 → 静态 → DNS 1 填 Mac 局域网 IP
  - AdGuardHome 使用标准 53 端口，Android 可直接使用，无需额外配置
- **方法二**：使用「私人 DNS」功能（Android 9+）
  - 设置 → 网络和互联网 → 私人 DNS → 主机名填入 AdGuardHome 的 DoH 地址
  - 需先给 AdGuardHome 配置域名（见 AdGuardHome 设置 → 加密设置）

**安装 mitmproxy 根证书：**

1. 将 `mitmproxy-ca-cert.cer` 传到手机
2. 设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书
3. 选择 `.cer` 文件安装

**配置代理：**

1. 设置 → Wi-Fi → 长按当前网络 → 修改网络 → 高级选项
2. 代理：手动 → 主机名：Mac 局域网 IP，端口：`8082`
3. 保存

> ⚠️ **Android 7+ 注意**：用户安装的 CA 证书默认不被 App 信任。
> 若红果短剧等 App 不信任用户证书，mitmproxy 无法解密其 HTTPS 流量。
> 解决方案：
> - **方案 1**：Android 7 以下设备 / 已 Root 设备将证书安装到系统证书目录
> - **方案 2**：使用 AdGuard for Android（本地 VPN 模式，自带证书注入）
> - **方案 3**：仅依赖 AdGuardHome DNS 层过滤（效果较弱但无需证书）

---

## 五、红果短剧广告拦截专项

### 5.1 工作原理

红果短剧（字节跳动旗下）的广告请求主要有两类：

1. **广告素材域名**：如 `ad.toutiao.com`、`api-access.skq-one.com` 等
   → AdGuardHome DNS 层直接拦截（返回 0.0.0.0）
2. **广告接口 API**：内嵌在业务域名（如 `*.snssdk.com`）中，路径含 `/ad/`、`/feed/ad`
   → mitmproxy 解密 HTTPS 后按路径规则拦截，返回 204 空响应

### 5.2 SSL Pinning 与自适应解密（关键）

红果短剧等字节系 App 启用了 **SSL Pinning（证书绑定）**，App 会校验服务器证书指纹，
mitmproxy 的自签证书会被拒绝。实测（2026-11-10）报错如下：

```
TLS-FAIL api5-normal-lq.fqnovel.com err=The client does not trust the proxy's certificate ...
```

**旧做法（已废弃）：整段 `--ignore-hosts` 透传**

把 `snssdk\.com|toutiao\.com|fqnovel\.com|zijieapi\.com|byteimg\.com...` 全部写进
`--ignore-hosts`。代价是：代理对这些域名完全透明，**广告流量看不见也拦不住**，
只剩 DNS 层可用。而残存广告恰恰走在业务 API / 内容 CDN 同一条链路上，
DNS 无从区分 —— 这正是"规则加了一堆、广告还在"的根本原因。

**现做法：按域名自适应解密 + 证书固定自动回退**

1. `mitmproxy/rules/passthrough-hosts.txt` 只列**必须透传**的内容/系统域名
   （`douyinvod`、`byteimg`、`douyinpic`、`fqnovelpic`、`bytegecko`、Apple 等）；
2. 其余域名（`snssdk`、`zijieapi`、`fqnovel` 业务 API、`toutiao`…）默认尝试解密，
   解密后 `block_ads.py` / `log_urls.py` 才看得见 URL；
3. `scripts/adaptive_tls.py` 监听客户端握手失败：
   - 出现 `does not trust the proxy's certificate` / `unknown ca` → **立即**判定为证书固定，
     写入 `mitmproxy/certs/pinned-hosts.txt`，此后该域名自动透传；
   - 其他握手失败累计 3 次同样降级。
   所以最坏情况只是"每个域名第一次连接失败一次"，App 重试即恢复，不会再出现
   "改一次规则、视频全挂"的循环。

**已验证的证书固定域名（`certs/pinned-hosts.txt` 会自动累积）**

```
api5-normal-lq.fqnovel.com
api5-normal-sinfonlinea.fqnovel.com
```

> ⚠️ 必须用 `--ignore-hosts` 命令行选项，不能用 `--set ignore_hosts=`
> （后者在当前 mitmproxy 版本不生效）。


### 5.3 mitmproxy 的 DNS 必须走 AdGuardHome（关键）

手机开启 HTTP 代理后，**域名解析发生在 mitmproxy 容器内**，而不是手机上。
如果 mitmproxy 容器使用公共 DNS（如 223.5.5.5），会出现致命漏洞：

```
手机（代理开） → mitmproxy
  ├─ 域名解析：用公共 DNS 直接解析 → 绕过 AdGuardHome
  ├─ 字节系域名 → --ignore-hosts 透传 → block_ads.py 看不到内容
  └─ 结果：ad.toutiao.com 等广告域名两层拦截全部失效，广告漏网
```

因此 `docker-compose.yml` 中 mitmproxy 的 `dns` 第一项必须指向
AdGuardHome 容器（固定 IP `172.20.0.2`）：

```yaml
adguardhome:
  networks:
    ad-net:
      ipv4_address: 172.20.0.2   # 固定 IP，供 mitmproxy 引用

mitmproxy:
  dns:
    - 172.20.0.2    # AdGuardHome（必须排第一）
    - 223.5.5.5     # 兜底
    - 119.29.29.29
```

效果：即使流量被透传，广告域名在**解析阶段**就被 AdGuardHome 拦死
（返回 0.0.0.0），连接直接失败，广告无法加载；视频域名有白名单不受影响。

### 5.4 规则文件

黑名单规则位于 `mitmproxy/rules/hongguo-blocklist.txt`，包含：

- 字节跳动广告 SDK 域名
- 字节电商广告素材源（`ecombdapi.com`、`ecombdimg.com`——红果"拼多多广告"的实际加载源）
- 拼多多全系封禁 11 个域名：`pinduoduo.com`、`yangkeduo.com`、`pddpic.com`、
  `pddugc.com`、`pddcdn.com`、`temu.com`、`pddpay.com`、`pinduoduo.net`、
  `pdd.net.cn`、`pddlive.com`、`yangshengba.com`
- 国内常见广告联盟域名（友盟、TalkingData、广点通等）
- 视频广告常见域名
- URL 关键词规则（`/ad/`、`/ads/`、`/api/ad/*` 等）
- 红果短剧专属广告接口路径

> 以上域名同时写入 AdGuardHome 自定义规则（`adguard/conf/AdGuardHome.yaml` 的
> `user_rules`），实现 DNS 层 + 代理层双重拦截。

**修改规则后无需重启**，脚本每 60 秒自动重载。也可重启 mitmproxy 容器立即生效：

```bash
docker compose restart mitmproxy
```

### 5.5 如何发现新的广告域名（抓包分析）

若发现红果短剧仍有广告，按以下步骤抓包分析：

1. 打开 mitmproxy Web UI: http://localhost:8081
2. 在手机上操作红果短剧，观看出现广告的场景
3. 在 Web UI 中筛选 `snssdk.com`、`toutiao.com`、`byteimg.com` 等域名
4. 观察广告出现时刻的请求，记录其 URL 路径特征
5. 将发现的广告域名或 URL 关键词追加到 `mitmproxy/rules/hongguo-blocklist.txt`
6. 查看拦截日志确认效果：

```bash
tail -f mitmproxy/certs/blocked.log
```

### 5.6 验证拦截效果 · 广告审计

```bash
# 一键审计：最近 N 分钟"广告类域名"到底拦住了什么、放过了什么
python3 scripts/ad-audit.py        # 默认 15 分钟
python3 scripts/ad-audit.py 60

# 查看 mitmproxy 拦截日志
./scripts/status.sh
tail -f mitmproxy/certs/blocked.log

# 解密可见性：被解密的字节系请求 URL
tail -f mitmproxy/certs/urls.log
```

`ad-audit.py` 的核心判读逻辑：

| 现象 | 含义 | 处置 |
|---|---|---|
| 「已拦截」里全是 `ads*` / `pangolin` / `ecombd*` | DNS 层在正常工作 | 无需处理 |
| 「放行」里出现新广告域名 | 黑名单缺口 | 加到 AdGuardHome `user_rules` / `hongguo-blocklist.txt` |
| 「放行」里全是内容域名（`p3-novel`、`douyinvod`、`api5-normal-*`） | 广告与内容同源，DNS 无解 | 见 5.7 |

### 5.7 实测结论：为什么"还在出广告"

2026-11-10 复测数据（最近 30 分钟，`python3 scripts/ad-audit.py 30`）：

```
已拦截  85  p3-aio.ecombdimg.com
已拦截  85  p26-item.ecombdimg.com
已拦截  84  p3-item.ecombdimg.com
已拦截  49  p3-ad-sign.byteimg.com
已拦截  36  log5-applog-lq.fqnovel.com
已拦截  13  ads3-normal-lq.zijieapi.com
已拦截   1  pgltt.pangolin-sdk-toutiao.com
```

结论分三层：

1. **DNS 层没问题**：广告 API / 广告素材域名（`ads*-normal-lq.zijieapi.com`、
   `p*-ad-sign.byteimg.com`、`ecombd*`、`pangolin-sdk-toutiao`、
   `odf.app-ads-services.com`、`impression-asia.chinaliftoff.io`）全部命中并沉洞，
   查询日志里没有任何"被放行的广告域名"。
2. **代理层无法补位**：红果 iOS 客户端对 `api*.fqnovel.com` 做了证书固定，
   mitmproxy 一解密就 `client does not trust the proxy's certificate`，
   没有解密就没有 URL、没有响应体，`block_ads.py` 对字节系流量完全不可见。
3. **剩下的广告是"内容同源"的**：红果的信息流广告位、剧集推广卡、开屏素材
   都由业务 API（`api5-normal-lq.fqnovel.com`）下发，素材走
   `p3-novel*.byteimg.com` / `p3-sign.douyinpic.com` / `douyinvod.com`
   这些**正常播放也必须用**的 CDN。DNS 能沉洞的都是"广告专属域名"，
   同源链路上的广告位无从区分；此外 App 会**本地缓存广告池**，
   即使域名已封，已缓存的广告仍会继续展示一段时间。

**所以"加规则"这条路已经到头了。** 要真正去掉这类同源广告，只有下面几种真实可行的手段：

| 手段 | 可行性 | 说明 |
|---|---|---|
| 清 App 缓存 + 长时间在线 | 立即验证 | 先排除"广告缓存"因素：App 内清缓存/重装，观察 1～2 天是否明显减少 |
| Android 版 + LSPatch/Frida | 高 | 安卓可脱壳、可 `frida-unpinning`，解密后按 JSON 字段剔除广告位，才是根治 |
| iOS 越狱 + Frida SSL unpinning | 低 | 需越狱设备；不越狱无法绕过证书固定 |
| 换第三方去广告客户端 | 视版权风险 | 与本项目无关 |

本项目当前的定位应调整为：**DNS 层把所有"广告专属域名"打干净（已达成），
代理层保留自适应解密能力用于排查与未来不固定证书的广告 SDK，不再指望它拦红果同源广告**。

### 5.8 规则分级策略：为什么"封得越狠越转圈"

实测数据（`python3 scripts/policy-audit.py 15`）暴露了一个此前没被发现的根本矛盾：

```
被 DNS 拦截、但 App 仍在高频连接的域名（2026-11-11）
  3148 次  mon11-misc-lq.fqnovel.com      ← 埋点，封了无所谓
  2305 次  p26-item.ecombdimg.com         ← 广告素材
  1625 次  ads3-normal-lq.zijieapi.com    ← 广告 API
   213 次  frontier100-toutiao-lf.fqnovel.com  ← 业务网关，封了 = 一直转圈
    94 次  tnc0-alisc1.zijieapi.com        ← 网络配置
    46 次  i.snssdk.com                    ← 通用 API 网关
```

`frontier100-toutiao-*.fqnovel.com` 是红果拉"剧集详情/播放参数"的网关，
`gecko*/tnc*/mssdk*/bsync*/polaris*` 是资源包、网络配置、设置、账号同步。
**这些域名和广告走的是同一套基础设施**：封住它们，广告确实少了，但 App 也拿不到播放参数，
表现为"视频一直转圈"；放开它们，App 正常，广告又回来了。

因此规则不能"一刀切"，本项目改成两档可切换策略，由 `scripts/policy.py` 统一管理
（直接写进 AdGuardHome 的 `user_rules`，带 `POLICY-BEGIN/END` 标记）：

```bash
python3 scripts/policy.py status    # 看当前档位
python3 scripts/policy.py stable    # 业务优先：放行基础设施，硬封广告/电商广告/埋点/拼多多（推荐）
python3 scripts/policy.py strict    # 拦截优先：基础设施一起封（旧行为，会转圈）
```

- `stable` 档放行的是**通配**（`@@||frontier100-toutiao-*.fqnovel.com^`、`@@||tnc*.zijieapi.com^` 等），
  因为 App 会在 lq/lf/hl 多个集群间切，写死单个节点会导致"某次启动就转圈"；
- 硬封保持 `ads*`、`*-ad-sign`、`ecombd*`、`isaas*`、`pangolin*`、`applog`、`mon*`、拼多多全家桶；
- 切换会自动停容器→改配置→起容器（AdGuardHome 运行时会覆盖 yaml，必须停容器再改），
  并打印切换后的验证表。

**2026-11-11 追加实测（两条新结论）**：

1. **图片 CDN 也被证书固定**。曾试着把 `douyinpic/byteimg/fqnovelpic` 从透传名单移出，
   让代理解密以获取"广告图 vs 正片封面"的 URL 差异，结果 `p3-novel.byteimg.com`、
   `lf3-reading.fqnovelpic.com` 都返回 `does not trust the proxy's certificate` —— 
   **iOS 端所有字节媒体域名都 pin，代理永远看不到内容**，这条路彻底封死（已回滚）。
2. **广告 API 会换集群**。11:26 的日志里出现 `ads5-normal-xh.zijieapi.com`（xh 集群），
   旧的写死 `-lq/-lf` 规则漏掉了它。现在规则改为通配：`||ads*-normal-*.zijieapi.com^`、
   `||p*-ad-sign.byteimg.com^`、`||ecombdimg.com^` 的 `p*-aio/p*-item`、
   `||isaas*-normal-*.ecombdapi.com^`、`||*.miaozhen.com^`、`||*.tanx.com^` 等，
   集群再切也不会漏。

### 5.9b 第三方 App 推广广告（"爱聊"这类）

红果 feed 里"看广告下载某 App"的卡片，属于第三方应用推广（穿山甲/巨量投放）。
这类广告的特点：**广告图仍是本地/同源 CDN 下发，DNS 拦不到**，但它的**落地页与下载**是独立域名。

2026-11-11 实测（"爱聊"广告）：
- 广告出现前后 **没有任何新增域名**查询 → 说明广告素材来自 App 本地广告池缓存，
  或来自已放行的同源 CDN，网络层没有任何新的可拦截点；
- 爱聊官方域名 `iliao.com` / `ailiao.mobi`（原品牌"陌声"）已加入 `THIRD_PARTY_PROMO` 段拦截，
  效果是**点击广告后无法打开落地页、无法下载**，广告主拿不到转化。

因此处理第三方推广广告的正确顺序是：
1. 拿到广告主域名就加进 `THIRD_PARTY_PROMO`（截断转化，长期能降低这类广告的投放权重）；
2. **清空 App 本地广告池**（卸载重装 / 清除 App 数据），让已缓存的广告素材失效——
   实测日志表明广告出现时没有新的网络请求，缓存是最可能的载体；
3. 用 `scripts/watch-ad.py` 实时抓下一次广告的真实请求。

### 5.9e 爱聊广告：域名到底了，但"显示"拦不掉

2026-11-11 补全爱聊域名族并实测：

```
iliao.com       → 0.0.0.0   （含 h5./api. 等全部子域）
ailiao.mobi     → 0.0.0.0
mosheng.com     → 0.0.0.0   （原品牌"陌声"旧域名，实测仍解析到阿里云，落地页可能回跳）
```

同时预堵同类"交友/婚恋"推广广告主：`tantanapp.com`(探探) / `immomo.com`(陌陌) /
`soulapp.cn`(Soul) —— 目的是掐掉**点击后的落地与下载**，让这类广告拿不到转化。

**必须承认的边界**：域名封得再全，也只会让"点广告打不开"，
**不能让广告卡片不显示**——广告条目由 `api5-normal-lq` 的 feed JSON 下发，
素材走已放行且证书固定的 `douyinpic`。iOS 侧能做的到此为止。

### 5.9d 决定性实测：图片 CDN 同样证书固定（2026-11-11 13:20）

把 `douyinpic` 从透传名单移出、让代理解密，观察 45 秒后日志：

```
TLS-FAIL p11.douyinpic.com  err=The client does not trust the proxy's certificate
PINNING-DETECTED p11.douyinpic.com -> 改为透传
TLS-FAIL p26.douyinpic.com  同上
TLS-FAIL p3.douyinpic.com   同上
urls.log 零新增（仅 gecko.zijieapi.com 可解密）
```

结论：**iOS 端字节系业务 API 与图片 CDN 全部证书固定，代理层零可见性。**
加上 13:16:55 复盘（拼多多广告出现时"无任何新增域名"，PDD 域名全部已拦），
可以断定：广告条目由 `api5-normal-lq.fqnovel.com` 的 feed JSON 服务端下发、
素材走已放行的 `douyinpic`，**DNS/代理双层在 iOS 上已到物理上限**。
广告主还在变（爱聊→天猫→拼多多），说明 feed 是实时刷新的，不是单纯缓存。

→ 要"一条广告都没有"，必须改客户端数据：见 `docs/android-frida-plan.md`。

### 5.10 能不能用 mitmproxy 自动保存"正在播放的视频"？

**在当前 iOS 环境下：不能。** 三条实测证据：

1. **视频流量不进代理**：全量 `diag.log` 里与视频相关的 CONNECT 只有腾讯视频/淘宝直播，
   红果这类域名（`v3/v6-reading.qznovelvod.com`）**一次都没有** —— 说明视频走 QUIC(UDP/443)
   或长连接直连，而 HTTP 代理只接管 TCP。
2. **就算进来也解不开**：`pinned-hosts.txt` 里已有
   `v3-reading.qznovelvod.com` / `v6-reading.qznovelvod.com`，判定依据是
   `The client does not trust the proxy's certificate`。
3. 拿不到明文体，就无法落盘。

**能力已经做好，条件一满足就自动工作**（三条链路，见下）：

| 组件 | 作用 | 当前是否触发 |
|---|---|---|
| `mitmproxy/scripts/save_video.py` | 自动保存**能解密**的视频（mp4/m3u8/ts/mpd、`video/*`），落盘并写 `captures/videos/index.tsv` | iOS 否（全被 pin/QUIC） |
| `scripts/android/capture-video-url.js` | Android 破 pinning 后从 feed JSON 提取播放地址，写 `/sdcard/redguo-videos.tsv`（时间/URL/建议文件名） | 需 Android |
| `scripts/dl-video.sh` | `adb pull` 该日志后逐条下载到 `captures/videos/`，并补齐索引（带去重） | 需 Android |

索引格式（`captures/videos/index.tsv`，制表符分隔）：

```
时间                  URL                                 文件名                        大小     主机   类型
2026-11-12 10:20:31   https://…/xxx.mp4                   20261112-102031_xxx.mp4       10485760  a.com  video
```

用法：

```bash
./scripts/dl-video.sh                       # 从 Android 设备拉日志并批量下载
./scripts/dl-video.sh <url> 我的短剧.mp4     # 直接下载单个 URL
```

注意：视频地址是**签名 URL**，通常几十分钟到几小时就失效，抓到就要立刻下载。

### 5.9c 实时盯广告流量

广告一出现就运行（手机侧继续操作，这边实时打印每一条连接）：

```bash
python3 scripts/watch-ad.py        # 默认 120 秒
python3 scripts/watch-ad.py 300    # 5 分钟
```

每行输出「时间 / 拦截或放行 / 域名 / 是否本轮首次出现」。判读：

- `放行` + `本轮首次出现` → 这次广告或内容的真实来源，记下来；
- `拦截` 但仍在连 → App 在撞墙，规则生效但也说明该域名对功能有影响。

### 5.9 按时间点复盘"这次为什么出广告"

用户能报出精确时间（如"11:26:20 又出广告了"）时，用这个工具一把定位：

```bash
python3 scripts/ad-moment.py 11:26:20      # 前后 90 秒
python3 scripts/ad-moment.py 11:26 --wide  # 前后 5 分钟
```

它会输出那一刻 ① 代理看到的全部连接 ② 该时段**新出现**的 DNS 查询（前 30 分钟没有过的），
并对每个域名标注当前是"拦截/放行"。判读规则：

- 新出现且**放行** → 这次广告的实际来源（或正片内容），据此决定要不要补规则；
- 全部**拦截** → 广告来自已放行的同源 CDN 或本地缓存，DNS 层到此为止。

**代价必须说清楚**：`stable` 档下广告会通过 `frontier` 网关随 feed 一起回来，
这是 iOS 上无法两全的根因（广告与内容同域名、且客户端证书固定，代理看不到内容）。
想要"一条广告都没有"，只能走 5.7 里 Android + Frida 那条路。

### 5.11 2026-11-14 复测：真正的原因是 DNS 层"死了"，不是规则不够

- **AdGuardHome 宕机 6 小时 22 分**：`docker inspect` 显示
  `failed to set up container networking: Address already in use`，
  原因是 compose 里 AdGuardHome 固定 `172.20.0.2`，而 mitmproxy 没固定，
  重启时先占了这个地址 → AdGuard 创建失败；`restart: unless-stopped` 对创建期失败无效，不会自愈。
  **修复**：mitmproxy 固定为 `172.20.0.3`。
- **代理层原来是空壳**：`blocked.log` 14 天里只有 Google 广告，红的广告域名
  （`ads3/ad-sign/ecombd/isaas/mon11`）一条都没写进 mitmproxy 名单，也没有 CONNECT 钩子。
  **修复**：`block_ads.py` 增加 23 条广告域名正则 + 内容白名单 + `http_connect()` 前置 403。
- **手机裸 DNS 从未走 AdGuard**：43000 条查询日志里客户端只有 `172.20.0.3`（代理容器），
  局域网 IP 出现 0 次；`pf` 转发未加载（53 被 mDNSResponder 占用，需 root）。
  → 这是 QUIC/HTTPDNS 的旁路口，跑一次 `./scripts/pf-enable.sh` 可收窄。
- **新增守护**：`scripts/watchdog.sh` 每 60 秒探测"广告域名是否真的沉洞"，
  连续 2 次异常自动重建容器栈（`restart` 策略救不了创建期失败，只有它能救）。
- **新增自检**：`./scripts/verify.sh` 输出 6 项实际效果，失败项直接给修复命令。

完整证据链与处置见 [`docs/analysis-2026-11-14.md`](docs/analysis-2026-11-14.md)。

---

## 六、日常运维

### 启动 / 停止

```bash
./scripts/start.sh            # 启动 + 健康自检 + 自动加载 pf 转发（会请求 sudo）
./scripts/start.sh --no-pf    # 只起容器，不动 pf
./scripts/stop.sh             # 停止容器（保留 pf 转发）
./scripts/stop.sh --with-pf   # 停止容器 + 卸载 pf 转发
./scripts/status.sh           # 只读状态
./scripts/doctor.sh           # 一键体检（含播放关键域名是否被误封）
python3 scripts/policy.py stable  # 规则档位：stable(能播/有少量广告) / strict(拦死/会转圈)
python3 scripts/policy-audit.py   # 交叉核对"被拦但 App 仍在连"的域名
```

### 启动成功但手机没网 / 服务不可用

按顺序排查（`./scripts/doctor.sh` 会把下面大部分直接判掉）：

| 症状 | 原因 | 修复 |
|---|---|---|
| 手机 DNS 全部超时、网页打不开 | **pf 转发丢失**（Mac 重启 / `pfctl -f /dev/null` 后） | `./scripts/start.sh`，或 `sudo pfctl -a adguard -f pf/adguard.anchor && sudo pfctl -e` |
| 换了个网络后突然全断 | **Mac 的 DHCP 地址变了**，手机里还是旧 IP | `./scripts/doctor.sh` 看当前 IP，把手机 DNS/代理改成新地址；建议在路由器给 Mac 做 DHCP 保留 |
| 本机能用、手机不通 | 隧道/防火墙拦了 Docker 端口映射 | 系统设置 → 网络 → 防火墙，允许 `com.docker.backend` 接受传入连接 |
| 8053 正常但 `:53` 不通 | `pf/adguard.anchor` 没加载 | 同上第 1 行 |
| 容器反复重启 | 配置或卷权限 | `docker compose logs adguardhome` |

### 查看日志

```bash
# 所有服务日志
docker compose logs -f

# 仅 mitmproxy
docker compose logs -f mitmproxy

# 仅 AdGuardHome
docker compose logs -f adguardhome
```

### 更新规则

AdGuardHome 的订阅规则会自动更新。mitmproxy 的黑名单手动编辑后自动生效：

```bash
# 编辑黑名单
vim mitmproxy/rules/hongguo-blocklist.txt

# 立即重载（可选，否则等 60 秒）
docker compose restart mitmproxy
```

### 升级镜像

```bash
docker compose pull
docker compose up -d
```

### 备份与恢复

只需备份两个目录即可完整迁移：

```bash
# 备份
tar czf adguard-backup.tar.gz adguard/ mitmproxy/certs/

# 恢复
tar xzf adguard-backup.tar.gz
```

---

## 七、常见问题（FAQ）

### Q1: mDNSResponder 无法停止（Input/output error）？

现代 macOS 的 **SIP（系统完整性保护）** 不允许停止 `mDNSResponder`，
执行 `launchctl unload` 会报 `Unload failed: 5: Input/output error`。

**本项目的解决方案：pf 端口转发**（无需停止 mDNSResponder）：

```bash
./scripts/pf-enable.sh
```

原理：
- mDNSResponder 继续占用 53 端口，负责 Mac 自身 DNS + Bonjour/AirDrop
- pf 防火墙将**局域网其他设备**发往 Mac 53 端口的请求转发到 AdGuardHome(8053)
- Mac 自身使用公共 DNS（`223.5.5.5`），不经过 AdGuardHome

**优势**：
- ✅ Bonjour/AirDrop/AirPlay 完全正常
- ✅ 手机用 Mac IP 作 DNS（标准 53 端口，无需 App）
- ✅ Mac 自身上网不受影响
- ✅ 不破坏任何系统服务

### Q2: 红果短剧开启代理后视频无法播放？

这是因为红果短剧启用了 **SSL Pinning**。本项目通过「自适应解密」解决：
- 内容/系统域名按 `rules/passthrough-hosts.txt` 透传 → SSL Pinning 验证通过 → 视频正常播放
- 一旦某个业务域名被检测到证书固定，`scripts/adaptive_tls.py` 会自动把它加入
  `certs/pinned-hosts.txt` 并改为透传，**不需要手工维护 ignore-hosts**

如果仍无法播放，请检查：
1. mitmproxy 容器的 `--ignore-hosts` 只保留内网 + 苹果域名的兜底项
2. `docker compose logs mitmproxy | grep "TLS handshake failed"` 看是否有新域名被解密
3. `cat mitmproxy/certs/pinned-hosts.txt` 确认相关域名已被自动登记
4. `mitmproxy/rules/passthrough-hosts.txt` 里是否漏了某个内容 CDN 域名

### Q3: 红果短剧广告仍未被拦截？

**先跑审计，不要靠猜**：

```bash
python3 scripts/ad-audit.py 15
```

然后按结果分三种情况处置：

1. **「放行」里出现新的广告域名** → 该域名没进黑名单，补到 AdGuardHome 用户规则。
2. **「放行」里全是内容域名** → 广告与内容同源（服务端内嵌广告位），
   DNS 层无解；红果 iOS 客户端又证书固定、无法解密改写，见 5.7 节结论。
3. **一条广告域名都没有，但广告仍出现** → 大概率是 App 本地缓存的广告池，
   清缓存 / 重装后观察 1～2 天；仍存在即属第 2 种。

### Q4: mitmproxy 启动后手机无法上网？

- 检查 mitmproxy 容器是否正常：`docker compose ps`
- 检查手机代理是否指向正确的 Mac IP 和端口 8082
- 检查根证书是否已正确安装并信任
- 查看 mitmproxy 日志：`docker compose logs mitmproxy`

### Q5: 安装证书后仍有 `SSL handshake failed`？

- 该 App 启用了 SSL Pinning，mitmproxy 无法解密
- **解决方案**：将该 App 的域名加入 mitmproxy 的 `--ignore-hosts` 列表（见 5.2 节），
  让其流量直接透传，不做 SSL 解密
- 此时该 App 的广告仅能依赖 AdGuardHome DNS 层过滤

### Q6: 如何让全屋设备都走 AdGuardHome？

登录路由器管理后台，将 LAN 口 DNS 改为运行 AdGuardHome 的 Mac 的局域网 IP。
注意：Mac 需保持开机，且 AdGuardHome 容器运行中。

### Q7: Docker Desktop 占用资源高？

可在 Docker Desktop → Settings → Resources 中限制 CPU 和内存。
AdGuardHome 和 mitmproxy 资源占用很低，2GB 内存足够。

---

## 八、进阶：增强拦截效果

### 8.1 维护 ignore-hosts 列表

若发现新的 App 因 SSL Pinning 无法使用，将其域名加入 `docker-compose.yml` 的
`--ignore-hosts` 列表，用竖线 `|` 分隔：

```yaml
- --ignore-hosts
- "现有域名|新域名\\.com"
```

修改后重启 mitmproxy：

```bash
docker compose up -d mitmproxy
```

### 8.2 配合第三方代理工具（iOS）

由于 AdGuard 官方 App 不在中国区 App Store，iOS 用户可使用以下替代方案：

- **Shadowrocket / Quantumult X**：配置 MITM + 重写规则，效果最好
- **Ad Blocker Pro**（国区 ¥38）：Safari 广告拦截 + DNS 过滤

本项目的黑名单规则可直接迁移为 URL 规则。

### 8.3 路由器级部署

若有软路由（OpenWrt/iKuai），可将 AdGuardHome 和 mitmproxy 部署在路由器上，
实现全屋透明代理，无需每台设备单独配置。

---

## 九、法律与伦理声明

本项目仅用于个人学习与研究，过滤自己设备上的广告。
请勿用于：
- 拦截他人设备的流量
- 破解付费内容
- 任何违反当地法律法规的用途

使用 HTTPS 中间人代理可能违反部分 App 的服务条款，请自行评估风险。

---

## 十、参考链接

- [AdGuardHome 官方文档](https://github.com/AdguardTeam/AdGuardHome/wiki)
- [mitmproxy 官方文档](https://docs.mitmproxy.org/)
- [anti-AD 广告过滤规则](https://github.com/privacy-protection-tools/anti-AD)
- [红果短剧广告拦截讨论](https://github.com/AdguardTeam/AdguardFilters/issues)
