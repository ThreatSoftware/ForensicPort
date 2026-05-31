"""Dashboard stats and IP rankings."""

from __future__ import annotations

import json
from collections import Counter

from rich.columns import Columns
from rich.panel import Panel

from .config import TPotConfig
from .es_client import ESClient
from . import ui


def cmd_stats(args, config: TPotConfig) -> int:
    ui.banner("T-Pot Dashboard", config.url)
    client = ESClient(config)
    filters = client.base_filters(args.lookback, args.external)

    data = client.search(
        {"bool": {"filter": filters}},
        aggs={
            "types": {"terms": {"field": "type.keyword", "size": 20}},
            "eventids": {"terms": {"field": "eventid.keyword", "size": 15}},
            "top_ips": {"terms": {"field": "src_ip.keyword", "size": 10}},
            "countries": {"terms": {"field": "geoip.country_name.keyword", "size": 8}},
        },
    )
    ag = data.get("aggregations", {})
    total = data.get("hits", {}).get("total", {})
    total_n = total.get("value", 0) if isinstance(total, dict) else total

    if args.json:
        ui.console.print(json.dumps({"total": total_n, "aggs": ag}, indent=2))
        return 0

    summary = ui.make_table(
        "Overview",
        [("Metric", {}), ("Value", {"justify": "right"})],
    )
    summary.add_row("Events", f"{total_n:,}")
    summary.add_row("Lookback", args.lookback)
    summary.add_row("Index", config.index)
    if args.external:
        summary.add_row("Filter", "external IPs only")
    ui.console.print(summary)
    ui.console.print()

    types_t = ui.make_table("Honeypots", [("Type", {}), ("Events", {"justify": "right"})])
    for b in ag.get("types", {}).get("buckets", []):
        types_t.add_row(b["key"], f"{b['doc_count']:,}")
    ips_t = ui.make_table("Top Source IPs", [("IP", {}), ("Hits", {"justify": "right"})])
    for b in ag.get("top_ips", {}).get("buckets", []):
        ips_t.add_row(b["key"], f"{b['doc_count']:,}")
    ui.console.print(Columns([Panel(types_t, border_style="green"), Panel(ips_t, border_style="yellow")]))

    ev_t = ui.make_table("Top Event IDs", [("Event", {}), ("Count", {"justify": "right"})])
    for b in ag.get("eventids", {}).get("buckets", [])[:12]:
        ev_t.add_row(b["key"], f"{b['doc_count']:,}")
    ui.console.print(ev_t)
    return 0


def cmd_ips(args, config: TPotConfig) -> int:
    ui.banner("Attacker IPs", args.lookback)
    client = ESClient(config)
    field_name = "geoip.country_name.keyword" if args.by_country else "src_ip.keyword"
    data = client.search(
        {"bool": {"filter": client.base_filters(args.lookback, args.external)}},
        aggs={"items": {"terms": {"field": field_name, "size": args.limit}}},
    )
    buckets = data.get("aggregations", {}).get("items", {}).get("buckets", [])
    if args.json:
        ui.console.print(json.dumps(buckets, indent=2))
        return 0
    title = "Countries" if args.by_country else "Source IPs"
    table = ui.make_table(title, [("#", {"width": 4}), ("Count", {"justify": "right"}), ("Name", {})])
    for i, b in enumerate(buckets, 1):
        table.add_row(str(i), f"{b['doc_count']:,}", b["key"])
    ui.console.print(table)
    return 0
