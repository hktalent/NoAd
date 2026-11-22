#!/usr/bin/env bash
# =============================================================================
# watchdog-install.sh —— 把 watchdog.sh 装成用户级 launchd 定时任务
#
# 特点：不需要 sudo（LaunchAgent 只作用于当前用户），开机/登录后自动运行，
#       每 60 秒探测一次 DNS 是否真的在拦广告，异常自动复活容器栈。
#
# 用法：
#   ./scripts/watchdog-install.sh          # 安装并立即加载
#   ./scripts/watchdog-install.sh --uninstall
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LABEL="com.51pwn.adguard.watchdog"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

if [[ "${1:-}" == "--uninstall" ]]; then
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || launchctl unload "$PLIST" 2>/dev/null || true
    rm -f "$PLIST"
    echo "[OK] 已卸载 $LABEL"
    exit 0
fi

chmod +x "$PROJECT_DIR/scripts/watchdog.sh"
mkdir -p "$HOME/Library/LaunchAgents"

cat >"$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>$PROJECT_DIR/scripts/watchdog.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StartInterval</key>
    <integer>60</integer>
    <key>StandardOutPath</key>
    <string>$PROJECT_DIR/.state/watchdog.out</string>
    <key>StandardErrorPath</key>
    <string>$PROJECT_DIR/.state/watchdog.err</string>
    <key>WorkingDirectory</key>
    <string>$PROJECT_DIR</string>
</dict>
</plist>
PLISTEOF

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"
launchctl kickstart -k "gui/$(id -u)/$LABEL" 2>/dev/null || true

echo "[OK] 已安装并加载：$PLIST"
echo "     查看状态： launchctl print gui/$(id -u)/$LABEL | head -20"
echo "     查看日志： tail -20 $PROJECT_DIR/.state/watchdog.log"
echo "     卸载：     ./scripts/watchdog-install.sh --uninstall"
