# 红果短剧去广告 · 可用配置快照（2026-12-10，已验证可播放）

> **这是"已知可用"基线。** 标签：`working-2026-12-10`
> 判据：iPhone 上红果短剧可正常播放正片；广告域名仍被 DNS 沉洞。
> 任何改动后请跑 `./scripts/verify.sh`，并对照本文件的"不要碰"清单。

---

## 一、整体架构

```
iPhone (Wi-Fi)
 ├─ DNS = 192.168.0.136 ──pf rdr(en0:53→8053)──▶ AdGuardHome 容器 (172.20.0.2, 容器内 :53)
 │                                                └─ 上游 DoH: dns.alidns.com / doh.pub
 │                                                   └─ 广告域名返回 0.0.0.0（沉洞）
 └─ HTTP 代理 = 192.168.0.136:8082 ──▶ mitmproxy 容器 (172.20.0.3, 容器内 :8080)
                                          ├─ 默认全透传（不解密，规避证书固定）
                                          └─ block_ads.py：遥测域名 CONNECT 403；其余放行
```

**关键认知**：主力拦截靠 **AdGuardHome 的 DNS 沉洞**；mitmproxy 只做辅助（且因为
`ADG_DECRYPT` 未开启 = 全透传，HTTP 层的 204/1x1 软拦**不生效**）。所以
**能不能播，取决于 DNS 放行了哪些域名**。

---

## 二、必须保持正确的参数（逐条对照）

### 2.1 AdGuardHome：`adguard/conf/AdGuardHome.yaml`

| 配置 | 值 | 为什么必须是这个 |
|---|---|---|
| `dns.port` | `53`（容器内），宿主映射 `8053` | pf rdr 的目标端口 |
| `dns.bind_hosts` | `[0.0.0.0]` | 双栈监听，容器内外都要能用 |
| **`dns.ratelimit`** | **`0`** | **2026-12-10 真凶**：`20` 时容器 40 并发解析 40% 失败、单次 25s，手机拉 CDN 全超时。改 0 后 160/160 成功、0.3s |
| `upstream_dns` | `https://dns.alidns.com/dns-query`、`https://doh.pub/dns-query` | 容器出站 UDP 53 100% `i/o timeout`，只能用 DoH |
| `bootstrap_dns` | 只留 `127.0.0.11` | 绝不能留 `223.5.5.5`（UDP 53 超时 → 每 20s 卡一次） |
| `fallback_dns` | 同上两个 DoH | 与 upstream 一致，避免回落死上游 |
| `upstream_mode` | `load_balance` | 原样保留 |
| `blocking_mode` | `default`（沉洞为 `0.0.0.0`） | 与 mitmproxy 的"连不上即失败"配合 |
| `user_rules` | 102 条，来自 `python3 scripts/policy.py stable` | 档位必须是 **stable** |
| `querylog.ignored` | `[127.0.0.1]` | 本机 dig 不写日志 |

### 2.2 Docker：`docker-compose.yml`

| 服务 | 配置 | 值 |
|---|---|---|
| adguardhome | 静态 IP | `172.20.0.2` |
| adguardhome | 端口 | `8053:53`(tcp+udp)、`3001:3000` |
| **mitmproxy** | **`dns`** | **只留 `172.20.0.2`**（去掉 223.5.5.5 / 119.29.29.29 —— 死上游导致 40% 解析失败） |
| mitmproxy | 静态 IP | `172.20.0.3`（不固定会被抢，导致 adguard 容器 Exited 255） |
| mitmproxy | 端口 | `8082:8080`（代理）、`8081:8081`（mitmweb，密码 mitmproxy） |
| mitmproxy | `--set` | `block_global=false`、`ssl_insecure=true`、`connection_strategy=lazy`、`upstream_cert=false`、`web_password=mitmproxy` |
| mitmproxy | `--ignore-hosts` | 见 compose 原文（内网/苹果域名不拦） |
| mitmproxy | 环境变量 | **不要**设 `ADG_DECRYPT=1`（字节系基本全 pinned，解密即握手失败）；**不要**设 `ADG_HARD_CONNECT=1` |

### 2.3 pf 转发（手机裸 DNS 进 AdGuard 的前提）

| 项 | 值 |
|---|---|
| anchor 名 | `adguard`，源 `pf/adguard.anchor` → 安装到 `/etc/pf.anchors/adguard` |
| `/etc/pf.conf` 引用 | `rdr-anchor "adguard"`（在 `dummet-anchor` 之后、filtering 之前，**顺序不能错**） |
| 规则 | `rdr pass on en0/lo0 inet proto tcp|udp from any to (en0) port 53 -> (en0) port 8053` + 按 IP 的 `hijack` 规则 |
| 保活 | `/Library/LaunchDaemons/com.51pwn.adguard.pf.plist`（开机自动 `pfctl -e` + 加载 anchor） |
| 强制 DNS 名单 | `.state/hijack-ips` = `192.168.0.133`、`192.168.0.134` |
| 重装 | `sudo ./scripts/pf-install.sh`（读 hijack-ips 自动追加规则） |
| 查规则 | `pfctl -a adguard -s nat`（`-s rules` 查不到！） |

### 2.4 守护与自检

| 路径 | 作用 |
|---|---|
| `scripts/watchdog.sh` + LaunchAgent `com.51pwn.adguard.watchdog`（60s） | 容器挂了自动拉起，状态在 `.state/watchdog.*` |
| `scripts/verify.sh` | 7 步实测：拦截/放行/代理 CDN 可达/pf/代理侧 DNS 健康度/设备是否在链路里 |
| `scripts/doctor.sh` | 体检与自动修复提示 |
| `scripts/policy.py` | 策略档：`status / stable / stable-exp / strict`，内置 7 项自检 |

---

## 三、域名 ↔ 用途 ↔ 判定（完整表见 `config/hongguo-domains.tsv`）

### 3.1 绝对不能封（一封就转圈 / "网络错误"）

| 域名 | 用途 |
|---|---|
| `webcast3-open-lf/lq.douyin.com`、`webcast5-open-lf/lq.douyin.com` | 播放器 open 接口（取播放配置），2026-12-10 误封导致无法播放 |
| `p3-webcast.douyinpic.com`、`p11-webcast.douyinpic.com` | 播放器素材/封面 CDN，同样一封就废 |
| `v3/v6/v9-reading.qznovelvod.com` | 视频 CDN（播放主链路） |
| `lf3-reading.fqnovelpic.com`、`p3-reading-sign.fqnovelpic.com` | 播放静态资源/签名 |
| `p3/p6/p9-novel-sign.byteimg.com`、`p3/p6-novel.byteimg.com` | 正片封面与素材签名 CDN |
| `p11/p26/p3.douyinpic.com`、`p3-sign.douyinpic.com` | 图片/封面 CDN |
| `api5-normal-lq/lf.fqnovel.com`、`frontier100-toutiao-lf.fqnovel.com` | 内容 API / 推荐流 / 配置下发 |
| `gecko5-lq.zijieapi.com`、`tnc0-aliec2.zijieapi.com`、`bsync3-normal-lq.zijieapi.com` | 资源包 / 网络配置 / 同步 |
| `i.snssdk.com`、`i-lq.snssdk.com`、`ecomuser.snssdk.com` | SDK 基础接口 / 电商用户态 |
| `pitaya.bytedance.com`、`content-open.douyin.com`、`pull-flv-l6.douyincdn.com` | 埋点白名单 / 内容开放 / 直播拉流 |

### 3.2 应当封（广告/埋点/归因）

`ads[3|5]-normal-l[qf].zijieapi.com`、`p[3|9]-ad-sign.byteimg.com`、
`p[3|26]-item.ecombdimg.com`、`p3-aio.ecombdimg.com`、
`isaas5-normal-lq.ecombdapi.com`、`ec3-core-lq.ecombdapi.com`、`ecom3-normal-lq.ecombdapi.com`、
`mon11-misc-lq.fqnovel.com`、`applog.zijieapi.com`、`log5-applog-lf.fqnovel.com`、
`pgltt.pangolin-sdk-toutiao.com`、`dig.bdurl.net`、`ma.zijieapi.com`。

### 3.3 已封但实测无害（别再为此纠结）

- `vas.snssdk.com`（虚拟服务/支付前查）
- `lf-webcast-gr-sourcecdn.bytegecko.com`（bytegecko 播放源；2026-12-10 封着也能播）

### 3.4 关于 IP 的说明

`fqnovel/zijieapi/douyinpic/byteimg/qznovelvod` 这类域名都是**多 CDN 轮询**，一次解析返回
5~7 个 IP 且分钟级变化，**不要记具体 IP**，只记"域名 → 允许/禁止"。表里的 IP 仅为
2026-12-10 15:36 UTC 的现场快照，用于快速判断"某个 IP 是谁"。要刷新：
`python3 scripts/snapshot-domains.py`。

---

## 四、已知坑（都踩过，别再踩）

1. **容器出站 UDP 53 不通** → AdGuard 上游只能用 DoH；`bootstrap_dns` 里任何 IP 型 DNS 都会每 20 秒卡一次。
2. **AdGuard `ratelimit` > 0** → 高并发解析成批失败，表现是"红果播不动/网络错误"。
3. **mitmproxy 的 `dns` 挂多个上游** → 死上游拖垮全部解析，只留 `172.20.0.2`。
4. **两个容器静态 IP 冲突** → adguardhome 被挤成 `Exited (255)` 静默宕机，必须固定 `172.20.0.2` / `172.20.0.3`。
5. **策略档跑到 `stable-exp` / `strict`** → 会封 `webcast*` 播放链路，日常必须 `stable`。
6. **`/etc/pf.conf` 里没有 `rdr-anchor "adguard"`** → 规则凭空丢弃，`pfctl -a ... -f` 静默成功但永不转发。
7. **`dig @<LAN IP> -p 8053` 不通不代表手机不通** → macOS 本机访问自己 LAN IP 走 lo0，rdr 时灵时不灵；以 `verify.sh` 第 7 步（日志里有没有外部客户端）为准。
8. **`docker logs` 里满屏 `Connect call failed ('0.0.0.0', 443)`** → 正常，那是被沉洞的广告域名。
9. **`ADG_DECRYPT=1` 会让字节系全挂**（证书固定），别开。

---

## 五、出问题时的 60 秒排查顺序

```bash
cd /Users/51pwn/MyWork/AdGuardHome
python3 scripts/policy.py status      # 1. 档位是不是 stable
docker ps | grep -E 'adguard|mitm'    # 2. 两个容器都在 Up？
./scripts/verify.sh                   # 3. 一键实测（看哪一步 ✘）
dig +short @127.0.0.1 -p 8053 webcast5-open-lf.douyin.com   # 4. 播放接口是否 0.0.0.0（0.0.0.0 = 又被封了）
dig +short @127.0.0.1 -p 8053 p3-ad-sign.byteimg.com        # 5. 广告是否仍沉洞（应为 0.0.0.0）
```

- 第 4 步返回 `0.0.0.0` → 档位或规则被改回实验档：`python3 scripts/policy.py stable`
- `verify.sh` 第 6 步（代理侧 DNS 健康度）失败 → compose 的 `dns` 又被加了公网 IP，或 `ratelimit` 被改回非 0
- 全部正常但手机仍报网络错误 → 先让手机**彻底杀掉 App 重开**；仍不行则临时关掉 Wi-Fi 里的 HTTP 代理（只留 DNS）做 A/B，判断是代理层还是 DNS 层

---

## 六、备份与回滚

| 内容 | 位置 |
|---|---|
| 本次基线打包 | `backups/working-2026-12-10.tar.gz`（含 yaml / compose / anchor / rules / scripts / 域名表） |
| 解包查看 | `backups/working-2026-12-10/` |
| AdGuard 配置历史备份 | `adguard/conf/AdGuardHome.yaml.bak-<epoch>`（policy.py 每次切档自动生成） |
| compose 备份 | `docker-compose.yml.bak-<epoch>` |
| git 标签 | `working-2026-12-10` |

回滚一条命令：

```bash
git checkout working-2026-12-10 -- adguard/conf/AdGuardHome.yaml docker-compose.yml pf/adguard.anchor
docker compose up -d --force-recreate && ./scripts/verify.sh
```
