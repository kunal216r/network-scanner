# netscan — Lab Network Scanner

A small, dependency-free Python network scanner for **authorized lab / own-network use only**.  
It discovers live hosts, scans TCP ports, detects common services (with basic banner grabbing), and exports results as JSON/CSV/TXT.

> **Safety / legal note:** Only scan networks and hosts you own or have explicit permission to test. Unauthorized scanning may be illegal or violate policy.

## Features

- **Host discovery**: ICMP ping sweep with optional TCP-probe fallback (helps when ICMP is blocked)
- **Port scanning**: concurrent TCP connect scan (top 20 / top 100 / custom ranges)
- **Service detection**: common port-to-service mapping + basic banner grabbing
- **Result export**: JSON, CSV, and plain-text reports
- **Basic reporting**: human-readable summary printed to the console
- **No external dependencies**: uses Python standard library only

## Requirements

- Python 3.9+ (tested with Python 3.11)
- Windows, Linux, or macOS
- For ICMP ping: system `ping` command available (default on most systems)

## Project layout

```text
network-scanner/
  netscan/
    __init__.py
    __main__.py      # allows `python -m netscan ...`
    cli.py           # command-line interface
    discovery.py     # host discovery (ping + TCP fallback)
    portscan.py      # TCP port scanning & banner grab
    services.py      # service description helpers
    report.py        # report building + export (JSON/CSV/TXT)
  README.md
```

## Usage

Run from the `network-scanner` directory:

```bash
python -m netscan <target> [options]
```

### Target formats

- Single IP: `192.168.1.10`
- CIDR: `192.168.1.0/24`
- Range: `192.168.1.1-50` or `192.168.1.1-192.168.1.50`
- Comma-separated: `192.168.1.10,192.168.1.20,192.168.1.0/28`

### Examples

Scan a local /24 with the default top 20 ports:

```bash
python -m netscan 192.168.1.0/24
```

Scan top 100 ports and export reports:

```bash
python -m netscan 192.168.1.0/24 -p top100 -o scan_results
```

Scan specific ports on a single host:

```bash
python -m netscan 192.168.1.10 -p 22,80,443,3389,8000-8100
```

Export to specific files:

```bash
python -m netscan 10.0.0.0/24 -p top20 --json report.json --csv report.csv --txt report.txt
```

Scan all targets even if ping fails (useful in labs that block ICMP):

```bash
python -m netscan 192.168.1.0/24 --scan-all -p 22,80,443
```

Quiet mode (suppress progress, still prints the report):

```bash
python -m netscan 192.168.1.0/24 -q
```

## Options

| Option | Description |
|---|---|
| `target` | Target IP/CIDR/range/list (required) |
| `-p, --ports` | `top20` (default), `top100`, or custom spec like `22,80,8000-8100` |
| `--timeout` | Per-port connect timeout in seconds (default: `0.8`) |
| `--ping-timeout` | Ping timeout in milliseconds (default: `800`) |
| `--workers` | Max concurrent port-scan workers (default: `200`) |
| `--host-workers` | Max concurrent host-discovery workers (default: `100`) |
| `--no-dns` | Skip reverse DNS lookups |
| `--no-tcp-fallback` | Disable TCP-probe fallback during discovery |
| `--show-closed` | Include closed ports in output |
| `--scan-all` | Port-scan all targets even if not detected as up |
| `-o, --output` | Base output path; writes `<base>.json/.csv/.txt` |
| `--json / --csv / --txt` | Write a specific report format to a path |
| `-q, --quiet` | Suppress progress messages |

## Output

The console report shows a summary and per-host open ports. Exported reports contain:

- **JSON**: full structured data (meta, summary, hosts, open ports, banners)
- **CSV**: one row per host+open-port (easy to filter in spreadsheets)
- **TXT**: the same human-readable report saved to a file

## How it works (high level)

1. **Host discovery** parses the target into IPs, pings them concurrently, and optionally tries a small TCP probe (80/443/22/445/139/3389) for hosts that block ICMP.
2. **Port scanning** performs TCP connect scans (`connect_ex`) concurrently and marks ports as open/closed/filtered based on the result.
3. **Service detection** maps common ports to service names and reads a small banner when available (e.g., SSH/HTTP/SMTP greetings). HTTP-like ports get a lightweight `HEAD` probe to elicit a response.
4. **Reporting** aggregates results into a structured report and exports to the selected formats.

## Limitations (by design)

- TCP connect scan only (no raw SYN/UDP scanning; those require elevated privileges and raw sockets).
- Service detection is best-effort (banner/port-based), not a full fingerprinting engine.
- Banner grabbing is minimal and may not identify all services.
- Intended for small/medium lab ranges; very large scans should be tuned with `--workers` and `--timeout`.

## License

Use freely in your own lab. No warranty.
