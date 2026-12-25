#!/usr/bin/env python3
"""本地 HTTP / SOCKS5 代理连通性与延迟自检工具。

面向低价月付节点日常抽检场景：
1. 零第三方依赖，仅使用 Python 标准库；
2. 支持批量检测本地 HTTP 与 SOCKS5 代理端口的 TCP 握手与隧道连通性；
3. 内置 --self-test 离线闭环模式，在 127.0.0.1 临时拉起模拟 HTTP/SOCKS5 代理完成全流程校验。
"""

from __future__ import annotations

import argparse
import json
import socket
import statistics
import struct
import sys
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlparse


@dataclass
class ProbeResult:
    proxy: str
    scheme: str
    target: str
    attempts: int
    success_count: int
    min_ms: Optional[float]
    median_ms: Optional[float]
    max_ms: Optional[float]
    status: str
    error: str = ""


def parse_proxy_url(raw: str) -> Tuple[str, str, int]:
    parsed = urlparse(raw.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "socks5", "socks5h"):
        raise ValueError(f"不支持的代理协议: {scheme or raw}")
    if not parsed.hostname or not parsed.port:
        raise ValueError(f"代理地址缺少主机或端口: {raw}")
    return scheme, parsed.hostname, parsed.port


def parse_target(target: str) -> Tuple[str, int, str]:
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        if not host:
            raise ValueError(f"无效目标 URL: {target}")
        return host, port, path
    if ":" in target:
        host, port_s = target.rsplit(":", 1)
        return host, int(port_s), "/"
    return target, 80, "/"


def _probe_http_once(proxy_host: str, proxy_port: int, target_host: str, target_port: int, path: str, timeout: float) -> float:
    start = time.perf_counter()
    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        req = (
            f"GET http://{target_host}:{target_port}{path} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            "User-Agent: peiqian-lowcost-node-log/1.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        head = sock.recv(256)
        if not head.startswith(b"HTTP/"):
            raise RuntimeError(f"HTTP 代理返回异常响应头: {head[:40]!r}")
        first_line = head.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        parts = first_line.split()
        if len(parts) < 2 or not parts[1].isdigit():
            raise RuntimeError(f"无法解析状态行: {first_line}")
        code = int(parts[1])
        if code >= 500:
            raise RuntimeError(f"代理或上游返回 5xx 状态码: {code}")
    return (time.perf_counter() - start) * 1000.0


def _probe_socks5_once(proxy_host: str, proxy_port: int, target_host: str, target_port: int, path: str, timeout: float) -> float:
    start = time.perf_counter()
    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        # Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 握手被拒绝: {greeting!r}")

        # CONNECT with domain name (ATYP=3)
        host_bytes = target_host.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
        sock.sendall(req)
        resp = sock.recv(4)
        if len(resp) < 4 or resp[0] != 5 or resp[1] != 0:
            raise RuntimeError(f"SOCKS5 CONNECT 失败: {resp!r}")
        atyp = resp[3]
        if atyp == 1:
            sock.recv(4 + 2)
        elif atyp == 3:
            ln = sock.recv(1)[0]
            sock.recv(ln + 2)
        elif atyp == 4:
            sock.recv(16 + 2)

        http_req = (
            f"HEAD {path} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(http_req)
        head = sock.recv(128)
        if not head.startswith(b"HTTP/"):
            raise RuntimeError(f"SOCKS5 隧道内未收到合法 HTTP 响应: {head[:40]!r}")
    return (time.perf_counter() - start) * 1000.0


def probe_proxy(proxy_url: str, target: str, attempts: int = 3, timeout: float = 4.0) -> ProbeResult:
    scheme, proxy_host, proxy_port = parse_proxy_url(proxy_url)
    target_host, target_port, path = parse_target(target)
    samples: List[float] = []
    last_err = ""
    for _ in range(max(1, attempts)):
        try:
            if scheme == "http":
                ms = _probe_http_once(proxy_host, proxy_port, target_host, target_port, path, timeout)
            else:
                ms = _probe_socks5_once(proxy_host, proxy_port, target_host, target_port, path, timeout)
            samples.append(round(ms, 2))
        except Exception as exc:
            last_err = str(exc)
    if not samples:
        return ProbeResult(
            proxy=proxy_url,
            scheme=scheme,
            target=target,
            attempts=attempts,
            success_count=0,
            min_ms=None,
            median_ms=None,
            max_ms=None,
            status="FAIL",
            error=last_err,
        )
    return ProbeResult(
        proxy=proxy_url,
        scheme=scheme,
        target=target,
        attempts=attempts,
        success_count=len(samples),
        min_ms=min(samples),
        median_ms=round(statistics.median(samples), 2),
        max_ms=max(samples),
        status="OK" if len(samples) == attempts else "PARTIAL",
        error=last_err if len(samples) < attempts else "",
    )


class _LoopbackMockServer:
    """离线自检专用的本地模拟 HTTP / SOCKS5 代理。"""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                try:
                    if self.mode == "http":
                        conn.recv(1024)
                        conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    else:
                        greeting = conn.recv(16)
                        if not greeting.startswith(b"\x05"):
                            continue
                        conn.sendall(b"\x05\x00")
                        conn.recv(256)
                        # Reply: VER=5, REP=0, RSV=0, ATYP=1, BND.ADDR=127.0.0.1, BND.PORT=0
                        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                        conn.recv(512)
                        conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass


def run_self_test() -> int:
    http_srv = _LoopbackMockServer("http")
    socks_srv = _LoopbackMockServer("socks5")
    http_srv.start()
    socks_srv.start()
    try:
        results = [
            probe_proxy(f"http://127.0.0.1:{http_srv.port}", "http://example.com/generate_204", attempts=3, timeout=2.0),
            probe_proxy(f"socks5://127.0.0.1:{socks_srv.port}", "http://example.com/generate_204", attempts=3, timeout=2.0),
        ]
    finally:
        http_srv.stop()
        socks_srv.stop()

    ok = all(r.status == "OK" and r.success_count == 3 and r.median_ms is not None for r in results)
    summary = {
        "mode": "self-test",
        "passed": ok,
        "results": [asdict(r) for r in results],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if ok else 1


def format_table(results: List[ProbeResult]) -> str:
    headers = ["Proxy", "Scheme", "Success", "Min(ms)", "Median(ms)", "Max(ms)", "Status"]
    rows = []
    for r in results:
        rows.append([
            r.proxy,
            r.scheme,
            f"{r.success_count}/{r.attempts}",
            "-" if r.min_ms is None else f"{r.min_ms:.2f}",
            "-" if r.median_ms is None else f"{r.median_ms:.2f}",
            "-" if r.max_ms is None else f"{r.max_ms:.2f}",
            r.status if not r.error else f"{r.status} ({r.error})",
        ])
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)] if rows else [len(h) for h in headers]
    line = " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    sep = "-+-".join("-" * w for w in widths)
    body = [" | ".join(row[i].ljust(widths[i]) for i, h in enumerate(headers)) for row in rows]
    return "\n".join([line, sep, *body])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="批量检测本地 HTTP/SOCKS5 代理端口的连通性与往返延迟。"
    )
    parser.add_argument(
        "--proxy",
        action="append",
        default=[],
        help="代理地址，例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:10808（可重复传入）",
    )
    parser.add_argument(
        "--target",
        default="http://www.gstatic.com/generate_204",
        help="探测目标 URL 或 host:port（默认 http://www.gstatic.com/generate_204）",
    )
    parser.add_argument("--attempts", type=int, default=3, help="每个代理连测次数（默认 3）")
    parser.add_argument("--timeout", type=float, default=4.0, help="单次探测超时秒数（默认 4.0）")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出检测结果")
    parser.add_argument("--tier-file", type=Path, help="可选：输出指定 tier_breakdown.json 的档位概览")
    parser.add_argument("--self-test", action="store_true", help="离线回环自检（无需外网）")
    return parser


def print_tier_summary(path: Path) -> int:
    data = json.loads(path.read_text(encoding="utf-8"))
    provider = data["provider"]
    cap_pct = int(data["rules"]["daily_cap_ratio"] * 100)
    print(f"{provider} 档位速览（单日上限 {cap_pct}%）")
    for tier in data.get("monthly_tiers", []):
        name = tier["name"]
        price = tier["prices"]["monthly"]
        quota = tier["quota_gb"]
        daily = tier["daily_cap_gb"]
        dev = tier["device_limit"]
        print(f"  [月付] {name}: ¥{price:.2f}/月 | {quota}GB | 单日上限 {daily}GB | {dev}台")
    for pack in data.get("onetime_packs", []):
        name = pack["name"]
        price = pack["one_time_price"]
        quota = pack["quota_gb"]
        daily = pack["daily_cap_gb"]
        dev = pack["device_limit"]
        print(f"  [不限时] {name}: ¥{price:.2f} | {quota}GB | 单日上限 {daily}GB | {dev}台")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.tier_file:
        return print_tier_summary(args.tier_file)
    if not args.proxy:
        print("请至少指定一个 --proxy，或使用 --self-test 执行离线自检。", file=sys.stderr)
        return 2
    results = [probe_proxy(p, args.target, attempts=args.attempts, timeout=args.timeout) for p in args.proxy]
    if args.json:
        print(json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2))
    else:
        print(format_table(results))
    return 0 if any(r.status == "OK" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
