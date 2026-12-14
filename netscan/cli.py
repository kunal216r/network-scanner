from __future__ import annotations

import argparse
import sys
from dataclasses import asdict
from typing import List

from .discovery import discover_hosts
from .portscan import TOP_PORTS_20, TOP_PORTS_100, parse_ports, scan_ports
from .report import build_report, format_text_report, write_csv, write_json, write_text


BANNER = """\
netscan - simple lab network scanner (authorized use only)
Scans only targets you specify. Do not use on networks without permission.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netscan",
        description="Discover live hosts, scan open TCP ports, and identify services on your own lab network.",
    )
    p.add_argument("target", help="Target IP, CIDR (e.g. 192.168.1.0/24), range (192.168.1.1-50), or comma-separated list")
    p.add_argument("-p", "--ports", default="top20", help="Ports to scan: 'top20' (default), 'top100', or a spec like 22,80,443,8000-8100")
    p.add_argument("--timeout", type=float, default=0.8, help="Per-port/connect timeout in seconds (default: 0.8)")
    p.add_argument("--ping-timeout", type=int, default=800, help="Ping timeout in milliseconds (default: 800)")
    p.add_argument("--workers", type=int, default=200, help="Max concurrent workers for port scanning (default: 200)")
    p.add_argument("--host-workers", type=int, default=100, help="Max concurrent workers for host discovery (default: 100)")
    p.add_argument("--no-dns", action="store_true", help="Skip reverse DNS lookups")
    p.add_argument("--no-tcp-fallback", action="store_true", help="Disable TCP-probe fallback during host discovery")
    p.add_argument("--show-closed", action="store_true", help="Include closed ports in results (noisy)")
    p.add_argument("--only-up", action="store_true", help="Only port-scan hosts detected as up (default behavior)")
    p.add_argument("--scan-all", action="store_true", help="Port-scan all targets even if host discovery did not confirm them up")
    p.add_argument("-o", "--output", default="", help="Base output path (without extension) to export JSON/CSV/TXT reports")
    p.add_argument("--json", default="", help="Write JSON report to this path")
    p.add_argument("--csv", default="", help="Write CSV report to this path")
    p.add_argument("--txt", default="", help="Write text report to this path")
    p.add_argument("-q", "--quiet", action="store_true", help="Suppress banner and progress messages (report still prints)")
    return p


def resolve_ports(spec: str) -> List[int]:
    s = spec.strip().lower()
    if s in ("top20", "top-20", "default"):
        return list(TOP_PORTS_20)
    if s in ("top100", "top-100"):
        return list(TOP_PORTS_100)
    return parse_ports(spec)


def log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(msg, file=sys.stderr)


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.quiet:
        print(BANNER, file=sys.stderr)

    try:
        ports = resolve_ports(args.ports)
    except Exception as e:
        print(f"Error parsing ports: {e}", file=sys.stderr)
        return 2
    if not ports:
        print("No valid ports specified.", file=sys.stderr)
        return 2

    log(f"[*] Target: {args.target}", args.quiet)
    log(f"[*] Ports: {len(ports)} port(s)", args.quiet)
    log("[*] Discovering hosts...", args.quiet)

    try:
        hosts = discover_hosts(
            args.target,
            timeout_ms=args.ping_timeout,
            workers=args.host_workers,
            tcp_fallback=not args.no_tcp_fallback,
            resolve_dns=not args.no_dns,
        )
    except Exception as e:
        print(f"Error during host discovery: {e}", file=sys.stderr)
        return 2

    up_hosts = [h for h in hosts if h.alive]
    log(f"[*] Host discovery complete: {len(up_hosts)}/{len(hosts)} host(s) up", args.quiet)

    scan_targets = hosts if args.scan_all else up_hosts
    if not scan_targets:
        log("[*] No live hosts found to port-scan. (Try --scan-all or --no-tcp-fallback adjustments.)", args.quiet)

    host_records: List[dict] = []
    # Include down hosts in report for completeness (unless scan-all mode produced them differently)
    scanned_ips = {h.ip for h in scan_targets}

    for idx, host in enumerate(scan_targets, start=1):
        log(f"[*] ({idx}/{len(scan_targets)}) Scanning {host.ip} ...", args.quiet)
        port_results = scan_ports(
            host.ip,
            ports,
            timeout=args.timeout,
            workers=args.workers,
            grab_banner=True,
            show_closed=args.show_closed,
        )
        open_ports = [asdict(p) for p in port_results if p.state == "open"]
        all_ports = [asdict(p) for p in port_results] if args.show_closed else open_ports
        rec = asdict(host)
        rec["open_ports"] = open_ports
        if args.show_closed:
            rec["scanned_ports"] = all_ports
        host_records.append(rec)

    # Add hosts that were discovered but not port-scanned (down hosts)
    for host in hosts:
        if host.ip not in scanned_ips:
            rec = asdict(host)
            rec["open_ports"] = []
            host_records.append(rec)

    # sort records by IP
    def ip_key(rec: dict):
        try:
            return tuple(int(x) for x in rec.get("ip", "0.0.0.0").split("."))
        except Exception:
            return (999, 999, 999, 999)

    host_records.sort(key=ip_key)

    scan_args = {
        "ports": args.ports,
        "port_count": len(ports),
        "timeout_s": args.timeout,
        "ping_timeout_ms": args.ping_timeout,
        "workers": args.workers,
        "host_workers": args.host_workers,
        "dns": not args.no_dns,
        "tcp_fallback": not args.no_tcp_fallback,
        "scan_all": args.scan_all,
    }
    report = build_report(args.target, scan_args, host_records)

    # Print human-readable report to stdout
    print(format_text_report(report))

    # Exports
    out_base = args.output.strip()
    json_path = args.json.strip() or (out_base + ".json" if out_base else "")
    csv_path = args.csv.strip() or (out_base + ".csv" if out_base else "")
    txt_path = args.txt.strip() or (out_base + ".txt" if out_base else "")

    if json_path:
        pth = write_json(report, json_path)
        log(f"[+] JSON report saved to: {pth}", args.quiet)
    if csv_path:
        pth = write_csv(report, csv_path)
        log(f"[+] CSV report saved to: {pth}", args.quiet)
    if txt_path:
        pth = write_text(report, txt_path)
        log(f"[+] Text report saved to: {pth}", args.quiet)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
