#!/usr/bin/env bash
# =============================================================================
# snapshot.sh —— 把"当前可用配置"整包备份 + 刷新域名→IP 表
#
# 用法： ./scripts/snapshot.sh [标签]      # 标签默认 working-<YYYY-MM-DD>
# 产物：
#   backups/<标签>/            解包后的可读副本
#   backups/<标签>.tar.gz      整包
#   config/hongguo-domains.tsv 域名→IP 快照（重新实测）
# 说明：只备份"配置与脚本"，不含 querylog / 证书 / 视频等大件（那些体积大且可再生成）。
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR" || exit 1

TAG="${1:-working-$(date +%Y-%m-%d)}"
DEST="backups/$TAG"
rm -rf "$DEST"; mkdir -p "$DEST"

copy() { # copy <相对路径>
    local src="$1"
    if [[ -e "$src" ]]; then
        mkdir -p "$DEST/$(dirname "$src")"
        cp -R "$src" "$DEST/$src"
        echo "  + $src"
    else
        echo "  ! 跳过（不存在）: $src"
    fi
}

echo "== 备份配置到 $DEST =="
copy docker-compose.yml
copy adguard/conf/AdGuardHome.yaml
copy pf/adguard.anchor
copy .state/hijack-ips
copy mitmproxy/rules
copy mitmproxy/scripts
copy scripts
copy config
copy docs/CONFIG-SNAPSHOT-2026-12-10.md
copy README.md

echo "== 刷新域名→IP 快照 =="
python3 scripts/snapshot-domains.py || echo "  ! 域名快照有不一致项，看上面输出"

echo "== 记录运行态 =="
{
    echo "# 快照时间: $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo
    echo "## docker ps"
    docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' | grep -E 'adguard|mitm' || true
    echo
    echo "## policy"
    python3 scripts/policy.py status 2>&1 | head -3 || true
    echo
    echo "## 关键参数"
    grep -nE "^  ratelimit:|^  port:|blocking_mode" adguard/conf/AdGuardHome.yaml || true
    grep -nE "ADG_DECRYPT|ADG_HARD_CONNECT|connection_strategy|upstream_cert" docker-compose.yml || true
    echo
    echo "## pf nat 规则（需 root，失败属正常）"
    pfctl -a adguard -s nat 2>/dev/null || echo "(需要 sudo)"
    echo
    echo "## LAN IP"
    ipconfig getifaddr en0 2>/dev/null || true
} > "$DEST/STATE.txt"
echo "  + STATE.txt"

cp "$DEST/STATE.txt" "$DEST/MANIFEST.txt" 2>/dev/null || true
tar -czf "backups/$TAG.tar.gz" -C backups "$TAG"
echo
echo "== 完成 =="
echo "  目录: $DEST"
echo "  包:   backups/$TAG.tar.gz ($(du -h "backups/$TAG.tar.gz" | cut -f1))"
echo
echo "回滚示例："
echo "  tar -xzf backups/$TAG.tar.gz -C /tmp && cp /tmp/$TAG/adguard/conf/AdGuardHome.yaml adguard/conf/ && docker restart adguardhome"
