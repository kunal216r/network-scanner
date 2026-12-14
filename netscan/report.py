from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def build_report(
    target: str,
    scan_args: Dict[str, Any],
    hosts: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build a structured report dict."""
    live_hosts = [h for h in hosts if h.get("alive")]
    total_open_ports = sum(len(h.get("open_ports", [])) for h in hosts)
    return {
        "meta": {
            "tool": "netscan (lab network scanner)",
            "version": "0.1.0",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "target": target,
            "scan_args": scan_args,
        },
        "summary": {
            "hosts_scanned": len(hosts),
            "hosts_up": len(live_hosts),
            "hosts_down": len(hosts) - len(live_hosts),
            "total_open_ports": total_open_ports,
        },
        "hosts": hosts,
    }


def write_json(report: Dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def write_csv(report: Dict[str, Any], path: str | Path) -> Path:
    """Write a flat CSV of open ports (one row per host+port)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []
    for host in report.get("hosts", []):
        open_ports = host.get("open_ports", [])
        if not open_ports:
            rows.append({
                "ip": host.get("ip"),
                "hostname": host.get("hostname") or "",
                "alive": host.get("alive"),
                "port": "",
                "state": "",
                "service": "",
                "banner": "",
            })
        else:
            for p in open_ports:
                rows.append({
                    "ip": host.get("ip"),
                    "hostname": host.get("hostname") or "",
                    "alive": host.get("alive"),
                    "port": p.get("port"),
                    "state": p.get("state"),
                    "service": p.get("service"),
                    "banner": p.get("banner", ""),
                })
    fieldnames = ["ip", "hostname", "alive", "port", "state", "service", "banner"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return path


def format_text_report(report: Dict[str, Any]) -> str:
    """Render a human-readable text report."""
    meta = report.get("meta", {})
    summary = report.get("summary", {})
    lines: List[str] = []
    lines.append("=" * 60)
    lines.append("NETWORK SCAN REPORT (authorized lab use only)")
    lines.append("=" * 60)
    lines.append(f"Time (UTC):  {meta.get('timestamp_utc', '')}")
    lines.append(f"Target:      {meta.get('target', '')}")
    lines.append(f"Hosts scanned: {summary.get('hosts_scanned', 0)}")
    lines.append(f"Hosts up:      {summary.get('hosts_up', 0)}")
    lines.append(f"Hosts down:    {summary.get('hosts_down', 0)}")
    lines.append(f"Open ports:    {summary.get('total_open_ports', 0)}")
    lines.append("")

    for host in report.get("hosts", []):
        if not host.get("alive"):
            continue
        hostname = host.get("hostname") or "-"
        rtt = host.get("rtt_ms")
        rtt_s = f"{rtt:.1f} ms" if isinstance(rtt, (int, float)) else "-"
        method = host.get("method") or "?"
        lines.append(f"Host: {host.get('ip')}  ({hostname})")
        lines.append(f"  Status: up   Method: {method}   RTT: {rtt_s}")
        open_ports = host.get("open_ports", [])
        if not open_ports:
            lines.append("  Open ports: none found (in scanned range)")
        else:
            lines.append("  Open ports:")
            lines.append(f"    {'PORT':<10}{'STATE':<10}{'SERVICE':<16}BANNER")
            for p in open_ports:
                port = str(p.get("port", ""))
                state = str(p.get("state", ""))
                service = str(p.get("service", ""))[:15]
                banner = str(p.get("banner", ""))[:60]
                lines.append(f"    {port:<10}{state:<10}{service:<16}{banner}")
        lines.append("")

    # List down hosts briefly
    down = [h.get("ip") for h in report.get("hosts", []) if not h.get("alive")]
    if down:
        lines.append(f"Down/unreachable hosts ({len(down)}):")
        # show up to 30 to keep report readable
        preview = down[:30]
        lines.append("  " + ", ".join(preview) + (" ..." if len(down) > 30 else ""))
        lines.append("")

    lines.append("=" * 60)
    lines.append("Note: Use only on networks you own or are authorized to test.")
    lines.append("=" * 60)
    return "\n".join(lines)


def write_text(report: Dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(format_text_report(report), encoding="utf-8")
    return path
