"""
诊断脚本：记录每一个进入 mitmproxy 的连接/请求详情，用于定位
"server connect 192.168.0.128:8082" 自连接回环的触发源。
只写日志，不修改任何流量。
"""
import time
from pathlib import Path
from mitmproxy import http, ctx

LOG = Path("/home/mitmproxy/.mitmproxy/diag.log")


LOG_MAX_BYTES = 20 * 1024 * 1024   # 单个日志上限 20MB，超出就轮转一份 .1


def _log(msg: str) -> None:
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        # 这个文件涨得很快（每条 CONNECT 一行，一天能到 150MB），必须自我限长，
        # 否则会把磁盘拖满、也会让 tail/grep 变得很慢。
        try:
            if LOG.exists() and LOG.stat().st_size > LOG_MAX_BYTES:
                bak = LOG.with_suffix(LOG.suffix + ".1")
                if bak.exists():
                    bak.unlink()
                LOG.rename(bak)
        except Exception:
            pass
        with LOG.open("a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
    except Exception:
        pass


def client_connected(ready) -> None:
    pass


def http_connect(flow: http.HTTPFlow) -> None:
    """CONNECT 隧道请求（HTTPS 经代理）"""
    c = flow.client_conn.peername[0] if flow.client_conn.peername else "?"
    _log(f"CONNECT target={flow.request.host}:{flow.request.port} from={c} "
         f"host_header={flow.request.host}")


def request(flow: http.HTTPFlow) -> None:
    c = flow.client_conn.peername[0] if flow.client_conn.peername else "?"
    host = flow.request.pretty_host
    # 重点标注命中代理自身地址的请求
    flag = " <<<SELF" if ("192.168.0.128" in host or "127.0.0.1" in host or host == "localhost") else ""
    _log(f"{flow.request.method} {flow.request.pretty_url} from={c}{flag}")
