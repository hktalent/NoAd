#!/usr/bin/env bash
# =============================================================================
# pf-enable.sh —— 启用「局域网 53 -> AdGuardHome 8053」端口转发
#
# 自 2026-12-08 起，本脚本只是 pf-install.sh 的入口：
#   真正的安装（写 /etc/pf.conf 的 anchor 引用）只有一处，避免两套逻辑打架。
#
# 历史坑（务必知道）：
#   旧版只执行 `pfctl -a adguard -f pf/adguard.anchor`。而 /etc/pf.conf 里
#   从来没有 `rdr-anchor "adguard"`，于是规则被塞进一个不被引用的 anchor，
#   pf 根本不评估 → 命令返回成功、端口却不转发 → 手机 DNS 全部超时。
#
# 用法：
#   ./scripts/pf-enable.sh            # 自动提权（会提示输入密码）
#   sudo ./scripts/pf-enable.sh       # 已是 root 时直接执行
#   sudo ./scripts/pf-enable.sh --remove
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL="$SCRIPT_DIR/pf-install.sh"

[[ -f "$INSTALL" ]] || { echo "[FAIL] 缺少 $INSTALL"; exit 1; }
[[ -x "$INSTALL" ]] || chmod +x "$INSTALL" 2>/dev/null || true

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    exec "$INSTALL" "$@"
fi

echo "需要管理员权限写入 /etc/pf.conf（只追加一段带标记的转发规则，原文件会备份）"
exec sudo "$INSTALL" "$@"
