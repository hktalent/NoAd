# 红果短剧广告拦截失败：逐条排除报告

日期：2026-11-10　环境：macOS + AdGuardHome v0.107.80(8053) + mitmproxy 12.3.1(8082)

## 一、排除矩阵

| # | 失败假设 | 验证方法 | 实测结果 | 判定 |
|---|---|---|---|---|
| 1 | AdGuard 没跑 / 规则没加载 | `dig @127.0.0.1 -p 8053 ads3-normal-lq.zijieapi.com A` | 返回 `0.0.0.0` | **排除** |
| 2 | 规则没匹配上（语法/订阅问题） | 查 querylog `Result.Rules` | 命中 `||ads3-normal-lq.zijieapi.com^`、`||p3-ad-sign.byteimg.com^` 等具体规则文本 | **排除** |
| 3 | 白名单把广告域名放回来了 | `grep '@@' AdGuardHome.yaml` | 只有 6 条：`hl.gtvvod.com`/`ixigua`/`douyinvod`/`bytedns1`/`aioho`/`huoshanstatic`，无广告域名 | **排除** |
| 4 | 代理没接管手机流量 | querylog `IP` 字段 / mitmproxy 日志 | 全部 DNS 来自 `172.20.0.3`（mitmproxy 容器）；日志里有 `[172.16.0.1:xxxxx]` 的手机连接 | **排除** |
| 5 | 代理解析绕过了 AdGuard（用了公网 DNS） | 容器内 `socket.getaddrinfo('ads3-normal-lq.zijieapi.com')` | `0.0.0.0`；`p11.douyinpic.com` → `117.139.140.182`（正常放行） | **排除** |
| 6 | 广告域名被放行（黑名单缺口） | `python3 scripts/ad-audit.py 60`，并穷举 90 分钟内全部放行域名 | 放行域名共 40 个，全是苹果系统域 + 字节**内容 CDN**，无一个广告域名 | **排除** |
| 7 | 广告用 IP 直连绕过 DNS | 解析 diag.log 中 CONNECT 目标为纯 IP 的记录 | 30 分钟内 95 次 IP 直连（`8.134.240.5`、`8.134.241.7`、`192.168.0.128`），均为字节 CDN/内网；与广告 CDN 真实 IP（`112.19.1.92`/`223.85.105.110`/`111.51.183.47`/`117.177.133.107`）无交集 | **排除** |
| 8 | 拦截只写在日志里、实际没断 | `docker compose logs mitmproxy \| grep "error establishing server connection"` | 持续输出 `Connect call failed ('0.0.0.0', 443)`，客户端就是手机 `172.16.0.1`，每 5 分钟 1000+ 次 | **排除（拦截在实时生效）** |
| 9 | 代理能解密广告 API，可以改 JSON | `certs/pinned-hosts.txt` / `adaptive_tls.log` | `api5-normal-lq.fqnovel.com` 等 28 个域名证书固定，解密即 `client does not trust the proxy's certificate` | **成立（但无法修补）** |
| 10 | 手机系统 DNS 没走本机 | querylog 来源 IP 分布（60 分钟） | 只有 `172.20.0.3`，从未出现手机 `172.16.0.1` → 手机的裸 DNS 请求不经过 AdGuard | **成立（旁路通道未监控）** |

## 二、结论：只剩两个真实原因

### 原因 A：广告是"存量"，不是"新拉取"（已证实）

广告专属域名（`ads3/ads5-normal-lq.zijieapi.com`、`p*-ad-sign.byteimg.com`、
`p*-item/p*-aio.ecombdimg.com`、`isaas5-normal-lq.ecombdapi.com`、`mon11-misc-lq.fqnovel.com`）
在最近 5 分钟内被手机尝试了 1000+ 次，**全部在 TCP 层连接失败**（服务器解析成 `0.0.0.0`）。
App 拿不到任何新的广告配置和素材，屏幕上仍然有广告 ⇒ 播的是本地广告池缓存，
以及服务端 feed 里内嵌的广告位（素材走 `p*-novel-sign.byteimg.com` /
`p3-sign.douyinpic.com` / `douyinvod.com`，这些是正片播放也必须用的 CDN）。

处置：
1. 删除 App 重装（清空沙盒里的广告池），重装后观察 1～2 天；
2. 若重装后照旧出广告 ⇒ 属于同源下发，DNS/代理在这一层已到上限。

### 原因 B：QUIC / UDP 443 结构性无法拦截（无法证伪，需改拓扑）

iOS 的 Wi-Fi 代理只覆盖 TCP。若 App 用 QUIC（UDP 443）拉素材，且域名由手机自己的
DNS/HTTPDNS 解析成真实 IP，则：
- 不经 AdGuard（第 10 项已证实手机裸 DNS 不在日志里）；
- 不经 mitmproxy（UDP 不走 HTTP 代理）；
两层同时失明。

macOS pf 也无法拦：手机并不以 Mac 为网关，QUIC 报文直接走 AP 出网。

处置（唯一真正的结构性解法）：
- 让手机**以 Mac 为网关**（Mac 开启"互联网共享"，手机连 Mac 开的热点，或手填 IP/网关指向 Mac），
  这样全部流量（含 UDP）都经过 Mac，可用 pf 直接 `block` UDP/443，强制回落 TCP，
  再经代理时域名解析已被沉洞 ⇒ 广告彻底断供；
- 现场核验命令（需 root）：
  ```bash
  sudo tcpdump -i en0 -n 'udp port 443' | head
  ```
  若看到手机 IP 的大量 UDP/443 ⇒ 原因 B 成立。

## 三、本轮已落地

- `scripts/ad-audit.py`：按分钟统计"已拦截/放行"，并用 DNS 报文 ANCOUNT 过滤 NXDOMAIN 噪音；
- `mitmproxy/scripts/adaptive_tls.py` 自适应解密 + 证书固定自动降级（28 个域名已自动学习）；
- `mitmproxy/rules/passthrough-hosts.txt` 显式透传名单；
- `docker-compose.yml` 的 `--ignore-hosts` 收缩到内网+苹果兜底。
