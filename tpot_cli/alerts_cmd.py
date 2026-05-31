"""Suricata and network alert listing."""

from __future__ import annotations

import json
import re
from collections import Counter

from .config import TPotConfig
from .es_client import ESClient, field, nested_get, coerce
from . import ui

# Suricata signatures that add noise without actionable intel
NOISE_ALERT_PATTERNS: tuple[str, ...] = (
    r"(?i)suricata ethertype unknown",
    r"(?i)^suricata (flow|stats|decoder|alert|tcp|udp|icmp)\b",
    r"(?i)^suricata stream",
    r"(?i)^suricata fr(?:ag)?\b",
    r"(?i)protocol\s+\d+\s+traffic",
    r"(?i)^invalid checksum",
    r"(?i)^tcp port \d+ traffic",
)

INTERESTING_ALERT_HINTS: tuple[str, ...] = (
    "exploit", "cve-", "malware", "trojan", "backdoor", "shellcode",
    "rce", "injection", "botnet", "miner", "c2", "command and control",
)

NOISE_ALERT_WILDCARDS: tuple[str, ...] = (
    "*Ethertype unknown*",
    "SURICATA STREAM*",
    "SURICATA STATS*",
    "SURICATA FRAG*",
    "SURICATA TCP*",
    "SURICATA UDP*",
    "SURICATA ICMP*",
    "SURICATA FLOW*",
)


def _is_noise_alert(signature: str) -> bool:
    sig = signature.strip()
    if not sig or sig.lower() == "suricata":
        return True
    for pat in NOISE_ALERT_PATTERNS:
        if re.search(pat, sig):
            return True
    return False


def _is_interesting_alert(signature: str) -> bool:
    low = signature.lower()
    return any(h in low for h in INTERESTING_ALERT_HINTS)


def _suricata_noise_must_not() -> list[dict]:
    return [{"wildcard": {"alert.signature": pat}} for pat in NOISE_ALERT_WILDCARDS]


def _signature(src: dict) -> str:
    for path in ("alert.signature", "suricata.eve.alert.signature", "message"):
        if "." in path:
            val = coerce(nested_get(src, path))
        else:
            val = coerce(src.get(path))
        if isinstance(val, str) and val.strip() and val != "Suricata":
            return val.strip()
    return ""


def cmd_alerts(args, config: TPotConfig) -> int:
    ui.banner("Network Alerts", f"Suricata · lookback {args.lookback}")
    client = ESClient(config)
    filters = client.base_filters(args.lookback, args.external)
    filters.append({"match": {"type": "Suricata"}})
    query: dict = {"bool": {"filter": filters, "must_not": _suricata_noise_must_not()}}

    if args.top:
        data = client.search(query, size=min(args.top * 200, 5000))
        hits = data.get("hits", {}).get("hits", [])
        ctr = Counter()
        for hit in hits:
            sig = _signature(hit.get("_source", {}))
            if sig and not _is_noise_alert(sig):
                ctr[sig] += 1
        buckets = [{"key": k, "doc_count": v} for k, v in ctr.most_common(args.top)]
        if args.json:
            ui.console.print(json.dumps(buckets, indent=2))
            return 0
        table = ui.make_table(f"Top {args.top} Signatures", [("#", {"width": 4}), ("Count", {"justify": "right"}), ("Signature", {})])
        for i, b in enumerate(buckets, 1):
            table.add_row(str(i), str(b["doc_count"]), ui.truncate(b["key"], 100))
        ui.console.print(table)
        if not buckets:
            ui.info("No Suricata signatures in window (mostly flow/stats events).")
        return 0

    data = client.search(query, size=args.limit)
    hits = data.get("hits", {}).get("hits", [])
    if args.json:
        ui.console.print(json.dumps([h.get("_source", {}) for h in hits], indent=2, default=str))
        return 0

    table = ui.make_table(
        f"Recent Alerts ({len(hits)})",
        [
            ("When", {"width": 20}),
            ("Src", {"width": 16}),
            ("Dst", {"width": 16}),
            ("Port", {"width": 6}),
            ("Signature", {"overflow": "fold"}),
        ],
    )
    for hit in hits:
        src = hit.get("_source", {})
        sig = _signature(src)
        if not sig or _is_noise_alert(sig):
            continue
        if args.cve and "CVE" not in sig.upper():
            continue
        table.add_row(
            field(src, "@timestamp")[:19].replace("T", " "),
            field(src, "src_ip"),
            field(src, "dest_ip"),
            str(src.get("dest_port", "—")),
            ui.truncate(sig, 90) or "—",
        )
    ui.console.print(table)
    return 0
