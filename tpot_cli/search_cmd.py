"""Ad-hoc Elasticsearch query."""

from __future__ import annotations

import json

from .config import TPotConfig
from .es_client import ESClient
from . import ui


def cmd_search(args, config: TPotConfig) -> int:
    ui.banner("ES Search", args.query)
    client = ESClient(config)
    body = {
        "query": {
            "bool": {
                "filter": client.base_filters(args.lookback, args.external),
                "must": [{"query_string": {"query": args.query, "default_operator": "OR"}}],
            }
        }
    }
    data = client.search(body, size=args.limit)
    hits = data.get("hits", {}).get("hits", [])
    total = data.get("hits", {}).get("total", {})
    total_n = total.get("value", "?") if isinstance(total, dict) else total
    ui.info(f"Total matches: {total_n}  (showing {len(hits)})")

    if args.json:
        ui.console.print(json.dumps([h.get("_source", {}) for h in hits], indent=2, default=str))
        return 0

    table = ui.make_table(
        "Results",
        [
            ("When", {"width": 20}),
            ("Type", {"width": 10}),
            ("Src IP", {"width": 16}),
            ("Event / Message", {"overflow": "fold"}),
        ],
    )
    for hit in hits:
        src = hit.get("_source", {})
        msg = src.get("message") or src.get("eventid") or src.get("input") or ""
        if isinstance(msg, str):
            msg = msg[:120]
        table.add_row(
            str(src.get("@timestamp", ""))[:19].replace("T", " "),
            str(src.get("type", "—")),
            str(src.get("src_ip", "—")),
            str(msg),
        )
    ui.console.print(table)
    return 0
