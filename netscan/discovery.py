from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Iterable, List, Optional


@dataclass
class HostResult:
    ip: str
    alive: bool = False
    hostname: Optional[str] = None
    method: str = ""
    rtt_ms: Optional[float] = None


def _parse_targets(target: str) -> List[str]:
    """Parse a target string into a list of IPs.

    Supports:
      - single IP: 192.168.1.10
      - CIDR: 192.168.1.0/24
      - range: 192.168.1.1-192.168.1.20 or 192.168.1.1-20
      - comma-separated list of the above
    """
    ips: List[str] = []
    for part in [p.strip() for p in target.split(",") if p.strip()]:
        # CIDR
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            # Skip network/broadcast for IPv4 unless /32
            if net.version == 4 and net.num_addresses > 2:
                ips.extend([str(h) for h in net.hosts()])
            else:
                ips.extend([str(h) for h in net])
            continue
        # Range
        if "-" in part:
            left, right = part.split("-", 1)
            left = left.strip()
            right = right.strip()
            if re.match(r"^\d+$", right):
                # short form: 192.168.1.1-20
                base = left.rsplit(".", 1)
                if len(base) != 2:
                    raise ValueError(f"Invalid range: {part}")
                start = int(base[1])
                end = int(right)
                prefix = base[0]
                for i in range(start, end + 1):
                    ips.append(f"{prefix}.{i}")
            else:
                start_ip = ipaddress.ip_address(left)
                end_ip = ipaddress.ip_address(right)
                if int(end_ip) < int(start_ip):
                    raise ValueError(f"Invalid range: {part}")
                cur = int(start_ip)
                while cur <= int(end_ip):
                    ips.append(str(ipaddress.ip_address(cur)))
                    cur += 1
            continue
        # Single IP or hostname
        try:
            ipaddress.ip_address(part)
            ips.append(part)
        except ValueError:
            # resolve hostname
            resolved = socket.gethostbyname(part)
            ips.append(resolved)
    # de-dup while preserving order
    seen = set()
    out = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _ping_host(ip: str, timeout_ms: int = 1000) -> tuple[bool, Optional[float]]:
    """Ping a host using the system ping command. Returns (alive, rtt_ms)."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        # Linux/macOS: -c 1, -W timeout in seconds (Linux) / ms varies on mac
        timeout_s = max(1, int(round(timeout_ms / 1000)))
        # macOS uses -W in ms, Linux uses -W in seconds; use -W seconds for portability
        cmd = ["ping", "-c", "1", "-W", str(timeout_s), ip]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=(timeout_ms / 1000) + 2,
        )
        output = proc.stdout + proc.stderr
        alive = proc.returncode == 0
        rtt = _parse_rtt(output)
        return alive, rtt
    except Exception:
        return False, None


def _parse_rtt(output: str) -> Optional[float]:
    # Windows: "Average = 1ms" or "time=1ms" / "time<1ms"
    # Linux: "time=0.123 ms"
    patterns = [
        r"time[=<]([\d\.]+)\s*ms",
        r"Average\s*=\s*([\d\.]+)ms",
        r"Average\s*=\s*([\d\.]+)\s*ms",
    ]
    for pat in patterns:
        m = re.search(pat, output, re.IGNORECASE)
        if m:
            try:
                return float(m.group(1))
            except ValueError:
                return None
    return None


def _tcp_probe(ip: str, ports: List[int], timeout: float = 0.5) -> bool:
    """Try connecting to a few common ports to detect hosts that block ICMP."""
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
                # 0 = open, 111/10061 = refused (host is up but port closed) - both mean alive
                if result == 0:
                    return True
                # On Windows refused is 10061, on Linux 111
                if result in (111, 10061, 10054):
                    return True
        except (socket.timeout, OSError):
            continue
    return False


def _reverse_dns(ip: str) -> Optional[str]:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None


def discover_hosts(
    target: str,
    timeout_ms: int = 800,
    workers: int = 100,
    tcp_fallback: bool = True,
    fallback_ports: Optional[List[int]] = None,
    resolve_dns: bool = True,
) -> List[HostResult]:
    """Discover live hosts in the target range.

    Uses ICMP ping first, then optional TCP connect probes as fallback.
    Only scans targets you provide (intended for authorized/lab networks).
    """
    ips = _parse_targets(target)
    if fallback_ports is None:
        fallback_ports = [80, 443, 22, 445, 139, 3389]

    results: List[HostResult] = []

    def check(ip: str) -> HostResult:
        alive, rtt = _ping_host(ip, timeout_ms=timeout_ms)
        method = "icmp"
        if not alive and tcp_fallback:
            if _tcp_probe(ip, fallback_ports, timeout=max(0.3, timeout_ms / 1000)):
                alive = True
                method = "tcp-probe"
                rtt = None
        if not alive:
            method = ""
        hostname = _reverse_dns(ip) if (alive and resolve_dns) else None
        return HostResult(ip=ip, alive=alive, hostname=hostname, method=method, rtt_ms=rtt)

    max_workers = min(workers, max(1, len(ips)))
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(check, ip): ip for ip in ips}
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception:
                ip = futs[fut]
                results.append(HostResult(ip=ip, alive=False))

    # sort by IP
    results.sort(key=lambda r: tuple(int(x) for x in r.ip.split(".") if x.isdigit()))
    return results
