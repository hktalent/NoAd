#!/usr/bin/env python3
"""
policy.py —— AdGuardHome 过滤策略管理器（分级封禁）

背景
----
之前"用户规则"是无脑堆叠：广告域名、埋点域名、以及 App 的**基础设施域名**
（frontier 业务网关、gecko 资源包、tnc 网络配置、mssdk 设置、bsync 同步）
全都被封了。结果：
  · 广告少量漏网（广告与内容走同一个网关域名，DNS 分不出来）
  · 视频一直转圈（网关/资源包域名被封，App 拿不到播放参数）

本脚本把用户规则改成两个可切换的**策略档**，用户规则区由脚本统一维护：

  stable  业务优先：放行基础设施域名，只硬封"广告专属"与埋点/电商域名
  strict  拦截优先：连基础设施一起封（旧行为，会转圈）

用法
----
  python3 scripts/policy.py status         # 查看当前档位
  python3 scripts/policy.py stable         # 切到业务优先（会重启 adguardhome）
  python3 scripts/policy.py strict         # 切到拦截优先
  python3 scripts/policy.py stable --dry   # 只打印将要写入的规则

实现要点
--------
AdGuardHome 运行时会自己改写 AdGuardHome.yaml，所以**必须先停容器再改文件**，
否则改完会被它覆盖回去。脚本默认执行：停容器 → 备份 → 改写 user_rules → 起容器。
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
CONF = PROJECT_DIR / "adguard" / "conf" / "AdGuardHome.yaml"

BEGIN = "  # >>> POLICY-BEGIN (managed by scripts/policy.py，请勿手改)"
END = "  # <<< POLICY-END"

# 基础设施域名：App 正常启动/播放必须用，封了会转圈或功能异常
# 用通配而不是逐个写死 —— 实测 App 会在 lq/lf/hl 等多集群间切换，
# 写死单个节点会导致"某个地区/某次启动就转圈"。
INFRA_ALLOW = [
    "@@||frontier100-toutiao-*.fqnovel.com^",   # 业务网关（播放参数/剧集详情）
    "@@||tnc*.zijieapi.com^",                   # 网络配置(TNC)
    "@@||tnc*.snssdk.com^",
    "@@||gecko*.zijieapi.com^",                 # Gecko 资源包（UI/模板）
    "@@||mssdk*.zijieapi.com^",                 # 设置/设备 SDK
    "@@||bsync*.zijieapi.com^",                 # 账号/状态同步
    "@@||saveu*.zijieapi.com^",
    "@@||polaris*.zijieapi.com^",               # 配置/灰度下发
    "@@||i.snssdk.com^",                        # 通用 API 网关
    "@@||is.snssdk.com^",
    "@@||i-lq.snssdk.com^",
    "@@||is-lq.snssdk.com^",
    "@@||timon.zijieapi.com^",
    "@@||pitaya.bytedance.com^",
    "@@||content-open.douyin.com^",
]

# 广告专属域名 / 广告 SDK / 电商广告（DNS 层能明确区分出来的）
AD_BLOCK = [
    # 字节广告素材与广告 API
    "||p3-ad-sign.byteimg.com^",
    "||p6-ad-sign.byteimg.com^",
    "||p9-ad-sign.byteimg.com^",
    "||p11-ad-sign.byteimg.com^",
    "||ads3-normal-lq.zijieapi.com^",
    "||ads5-normal-lq.zijieapi.com^",
    "||ads3-normal-lf.zijieapi.com^",
    "||ads5-normal-lf.zijieapi.com^",
    "||abtest3-misc-lq.zijieapi.com^",
    # 穿山甲 / 巨量
    "||pangolin-sdk-toutiao.com^",
    "||pangolin16.sgsnssdk.com^",
    "||pgltt.pangolin-sdk-toutiao.com^",
    # 电商广告素材（抖音商城投放）
    "||p3-aio.ecombdimg.com^",
    "||p26-item.ecombdimg.com^",
    "||p3-item.ecombdimg.com^",
    "||isaas5-normal-lq.ecombdapi.com^",
    "||isaas3-normal-lf.ecombdapi.com^",
    "||ec3-core-lq.ecombdapi.com^",
    "||ec5-core-lq.ecombdapi.com^",
    "||ecom3-normal-lq.ecombdapi.com^",
    "||ecom5-normal-lq.ecombdapi.com^",
    # 第三方广告 / 追踪
    "||odf.app-ads-services.com^",
    "||impression-asia.chinaliftoff.io^",
    "||wmzfylgdsz.com^",
    "||market.wsskj520.cn^",
]

# 埋点 / 日志（不影响播放，封掉省流量+隐私）
TRACK_BLOCK = [
    "||log5-applog-lq.fqnovel.com^",
    "||log3-applog-lq.fqnovel.com^",
    "||rtlog3-applog-lq.fqnovel.com^",
    "||rtlog5-applog-lq.fqnovel.com^",
    "||mon3-misc-lq.fqnovel.com^",
    "||mon11-misc-lq.fqnovel.com^",
    "||mon11-misc-lf.fqnovel.com^",
    "||ma.zijieapi.com^",
    "||applog.zijieapi.com^",
    "||rtapplog.zijieapi.com^",
    "||mon.toutiaocloud.com^",
    "||vas.snssdk.com^",
    "||dig.bdurl.net^",  # HTTPDNS：封掉可防止 App 自解析绕过 DNS
]

# 拼多多全家桶（用户明确要求全封）
PDD_BLOCK = [
    "||pinduoduo.com^",
    "||yangkeduo.com^",
    "||pddpic.com^",
    "||pddugc.com^",
    "||pddcdn.com^",
    "||temu.com^",
    "||pddpay.com^",
    "||pdd.net.cn^",
    "||pinduoduo.net^",
    "||pddlive.com^",
    "||yangshengba.com^",
]

# 通用第三方广告联盟 / 统计（与红果无关，历史保留）
COMMON_BLOCK = [
    "||ad.toutiao.com^",
    "||api-access.skq-one.com^",
    "||log.snssdk.com^",
    "||ad-sdk.snssdk.com^",
    "||adservice.google.com^",
    "||doubleclick.net^",
    "||googlesyndication.com^",
    "||umeng.com^",
    "||cnzz.com^",
    "||talkingdata.com^",
    "||gdt.qq.com^",
    "||e.qq.com^",
    "||byteadverts.com^",
    "||ecombdapi.com^",
    "||ecombdimg.com^",
    "||p6-mgsdk-sign.byteimg.com^",
    "||p9-mgsdk-sign.byteimg.com^",
]

# 内容/播放相关的已知例外（避免误伤正片）
COMMON_ALLOW = [
    "@@||hl.gtvvod.com^",
    "@@||ixigua.com^",
    "@@||douyinvod.com^",
    "@@||bytedns1.com^",
    "@@||aioho.com^",
    "@@||huoshanstatic.com^",
]

POLICIES = {
    # 业务优先：放行基础设施，硬封广告+埋点+电商+拼多多
    "stable": (INFRA_ALLOW + COMMON_ALLOW, AD_BLOCK + TRACK_BLOCK + PDD_BLOCK + COMMON_BLOCK),
    # 拦截优先：不分青红皂白全封（旧行为，会转圈）
    "strict": (COMMON_ALLOW, AD_BLOCK + TRACK_BLOCK + PDD_BLOCK + COMMON_BLOCK
               + [r.replace("@@", "") for r in INFRA_ALLOW]),
}


def build_rules(policy: str) -> list[str]:
    allow, block = POLICIES[policy]
    lines = [f"  - '! policy = {policy}（scripts/policy.py 生成，改规则请改脚本）'"]
    if allow:
        lines.append("  - '! ---- 基础设施白名单（不放行会转圈）----'")
        lines += [f"  - '{r}'" for r in allow]
    lines.append("  - '! ---- 广告/电商广告 ----'")
    lines += [f"  - '{r}'" for r in AD_BLOCK]
    lines.append("  - '! ---- 埋点/日志/HTTPDNS ----'")
    lines += [f"  - '{r}'" for r in TRACK_BLOCK]
    lines.append("  - '! ---- 拼多多全家桶（用户要求全封）----'")
    lines += [f"  - '{r}'" for r in PDD_BLOCK]
    return lines


def read_conf() -> list[str]:
    return CONF.read_text(encoding="utf-8").splitlines()


def current_policy() -> str:
    for line in read_conf():
        if "policy =" in line:
            return line.split("policy =", 1)[1].split("（")[0].strip()
    return "unknown"


def rewrite(policy: str, dry: bool = False) -> None:
    lines = read_conf()
    gen = [BEGIN] + build_rules(policy) + [END]

    try:
        start = next(i for i, l in enumerate(lines) if l.strip() == "user_rules:")
    except StopIteration:
        sys.exit("找不到 user_rules: 段，配置文件结构异常")

    end = start + 1
    while end < len(lines) and (lines[end].startswith("  - ") or lines[end].strip().startswith("- ")):
        end += 1

    body = lines[start + 1:end]
    # 只替换我们管理过的区间；首次运行整段接管
    if any(BEGIN.strip() in b for b in body):
        b0 = next(i for i, b in enumerate(body) if BEGIN.strip() in b)
        b1 = next(i for i, b in enumerate(body) if END.strip() in b)
        new_body = body[:b0] + gen + body[b1 + 1:]
    else:
        new_body = gen

    out = lines[:start + 1] + new_body + lines[end:]

    if dry:
        print("\n".join(gen))
        return

    # AdGuardHome 运行时会覆盖配置，必须先停容器
    subprocess.run(["docker", "compose", "stop", "adguardhome"], cwd=PROJECT_DIR, check=False)
    bak = CONF.with_suffix(f".yaml.bak-{int(time.time())}")
    shutil.copy2(CONF, bak)
    CONF.write_text("\n".join(out) + "\n", encoding="utf-8")
    subprocess.run(["docker", "compose", "start", "adguardhome"], cwd=PROJECT_DIR, check=True)
    print(f"已切换到 policy={policy}（备份: {bak.name}），等待 AdGuardHome 就绪 ...")
    time.sleep(6)


def verify() -> None:
    """切换后自检：基础设施应能解析，广告应沉洞"""
    checks = [
        ("frontier100-toutiao-lf.fqnovel.com", "应放行", "play"),
        ("gecko5-lq.zijieapi.com", "应放行", "play"),
        ("api5-normal-lq.fqnovel.com", "应放行", "play"),
        ("p11.douyinpic.com", "应放行", "play"),
        ("ads3-normal-lq.zijieapi.com", "应拦截", "ad"),
        ("p3-ad-sign.byteimg.com", "应拦截", "ad"),
        ("pinduoduo.com", "应拦截", "ad"),
    ]
    print(f"{'域名':45} {'期望':8} 结果")
    bad = 0
    for host, expect, kind in checks:
        r = subprocess.run(
            ["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", "-p", "8053", host, "A"],
            capture_output=True, text=True,
        ).stdout.strip()
        blocked = "0.0.0.0" in r
        actual = "拦截" if blocked else ("放行" if r else "无应答")
        ok = (kind == "ad" and blocked) or (kind == "play" and r and not blocked)
        if not ok:
            bad += 1
        print(f"{host:45} {expect:8} {actual}{'' if ok else '   <== 不符'}")
    if bad:
        print(f"\n{bad} 项不符合预期")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["stable", "strict", "status"])
    ap.add_argument("--dry", action="store_true", help="只打印规则，不改文件")
    a = ap.parse_args()

    if a.action == "status":
        print(f"当前策略: {current_policy()}   ({CONF})")
        return

    rewrite(a.action, dry=a.dry)
    if not a.dry:
        verify()


if __name__ == "__main__":
    main()
