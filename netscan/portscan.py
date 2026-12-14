from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class PortResult:
    port: int
    state: str  # open, closed, filtered
    service: str = ""
    banner: str = ""


def parse_ports(spec: str) -> List[int]:
    """Parse port spec like '22,80,443,8000-8100' into sorted unique list."""
    ports: set[int] = set()
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        if "-" in part:
            a, b = part.split("-", 1)
            start, end = int(a.strip()), int(b.strip())
            if start > end:
                start, end = end, start
            for p in range(start, end + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


TOP_PORTS_20 = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
TOP_PORTS_100 = TOP_PORTS_20 + [
    7, 9, 13, 17, 19, 20, 26, 37, 69, 79, 81, 88, 102, 106, 113, 119, 135, 161, 162, 179,
    199, 389, 427, 443, 444, 464, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 902, 912, 990, 1025, 1026, 1027, 1028, 1029, 1433, 1521, 2049, 2121, 2375, 2376,
    3000, 3128, 3306, 3389, 4443, 5000, 5432, 5672, 5900, 5985, 5986, 6379, 7001, 8000,
    8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9443, 10000, 11211, 27017
]
# de-dup while preserving rough order
_seen = set()
TOP_PORTS_100 = [p for p in TOP_PORTS_100 if not (p in _seen or _seen.add(p))]


def _grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Try to read a banner from an open socket."""
    try:
        sock.settimeout(min(timeout, 1.5))
        # For HTTP-like ports, send a simple request to provoke a response
        if port in (80, 8080, 8000, 8008, 8081, 8888, 3000, 5000, 8443, 9443):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        elif port in (443,):
            # can't do TLS here; just skip banner
            return ""
        else:
            # Some services (SMTP/FTP/SSH) send banner on connect; try a small recv
            pass
        data = sock.recv(1024)
        if not data:
            return ""
        # Decode safely
        text = data.decode("utf-8", errors="replace").strip()
        # keep first line, limit length
        first = text.splitlines()[0] if text else ""
        return first[:200]
    except Exception:
        return ""


def scan_port(ip: str, port: int, timeout: float = 1.0, grab_banner: bool = True) -> PortResult:
    """Scan a single TCP port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                banner = _grab_banner(s, port, timeout) if grab_banner else ""
                service = _guess_service(port, banner)
                return PortResult(port=port, state="open", service=service, banner=banner)
            # Connection refused = host up, port closed
            if result in (111, 10061):
                return PortResult(port=port, state="closed")
            # Timeout / unreachable / filtered
            return PortResult(port=port, state="filtered")
    except socket.timeout:
        return PortResult(port=port, state="filtered")
    except OSError:
        return PortResult(port=port, state="filtered")


def _guess_service(port: int, banner: str) -> str:
    """Guess service name from port and banner."""
    common = {
        20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
        53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
        139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
        445: "smb", 465: "smtps", 514: "syslog", 543: "klogin", 587: "smtp-submission",
        631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
        2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "http-alt", 3306: "mysql",
        3389: "rdp", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "winrm-http",
        5986: "winrm-https", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
        8888: "http-alt", 9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch",
        9443: "https-alt", 10000: "webmin", 11211: "memcached", 27017: "mongodb",
    }
    b = (banner or "").lower()
    if "ssh-" in b:
        return "ssh"
    if b.startswith("220") and ("ftp" in b or "filezilla" in b):
        return "ftp"
    if b.startswith("220") and ("smtp" in b or "mail" in b or "esmtp" in b):
        return "smtp"
    if "http/" in b or "server:" in b:
        if port == 443 or port == 8443:
            return "https"
        return "http"
    if "mysql" in b or "mariadb" in b:
        return "mysql"
    if "redis" in b:
        return "redis"
    if "smtp" in b:
        return "smtp"
    if "rdp" in b:
        return "rdp"
    return common.get(port, "unknown")


def scan_ports(
    ip: str,
    ports: List[int],
    timeout: float = 1.0,
    workers: int = 200,
    grab_banner: bool = True,
    show_closed: bool = False,
) -> List[PortResult]:
    """Scan a list of TCP ports on a host."""
    results: List[PortResult] = []
    if not ports:
        return results
    max_workers = min(workers, max(1, len(ports)))

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(scan_port, ip, p, timeout, grab_banner): p for p in ports}
        for fut in as_completed(futs):
            try:
                r = fut.result()
            except Exception:
                r = PortResult(port=futs[fut], state="filtered")
            if show_closed or r.state == "open":
                results.append(r)

    results.sort(key=lambda r: r.port)
    return results
