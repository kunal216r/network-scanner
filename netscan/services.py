from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import List, Optional

from .portscan import PortResult


def describe_service(port_result: PortResult) -> str:
    """Return a human-friendly service description."""
    name = port_result.service or "unknown"
    banner = (port_result.banner or "").strip()
    if banner:
        # Trim noisy banners a bit
        short = banner.replace("\r", " ").replace("\n", " ").strip()
        if len(short) > 80:
            short = short[:77] + "..."
        return f"{name} ({short})"
    return name


def enrich_results(results: List[PortResult]) -> List[dict]:
    """Convert port results to dicts with a friendly description field."""
    out = []
    for r in results:
        d = asdict(r)
        d["description"] = describe_service(r)
        out.append(d)
    return out
