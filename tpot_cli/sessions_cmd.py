"""SSH session and login listing."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from .config import TPotConfig
from .es_client import ESClient, field
from . import ui


@dataclass
class SessionRecord:
    timestamp: str
    source_ip: str
    eventid: str
    username: str
    password: str
    message: str


def cmd_sessions(args, config: TPotConfig) -> int:
    ui.banner("SSH Sessions", f"lookback {args.lookback}")
    client = ESClient(config)
    filters = client.base_filters(args.lookback, args.external)
    if args.success:
        filters.append({"term": {"eventid": "cowrie.login.success"}})
    else:
        filters.append({"wildcard": {"eventid": "cowrie.login*"}})

    data = client.search({"bool": {"filter": filters}}, size=args.limit)
    rows: list[SessionRecord] = []
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        rows.append(
            SessionRecord(
                timestamp=field(src, "@timestamp")[:19],
                source_ip=client.extract_ip(src),
                eventid=field(src, "eventid"),
                username=field(src, "username"),
                password=field(src, "password"),
                message=field(src, "message")[:120],
            )
        )

    if args.json:
        ui.console.print(json.dumps([asdict(r) for r in rows], indent=2))
        return 0

    table = ui.make_table(
        f"Logins ({len(rows)})",
        [
            ("When", {"width": 20}),
            ("Source IP", {"width": 16}),
            ("Event", {"width": 22}),
            ("User", {"width": 14}),
            ("Password", {"width": 16}),
            ("Message", {"overflow": "fold"}),
        ],
    )
    for r in rows:
        table.add_row(
            r.timestamp.replace("T", " "),
            r.source_ip,
            r.eventid.replace("cowrie.", ""),
            r.username or "—",
            r.password or "—",
            ui.truncate(r.message, 60),
        )
    ui.console.print(table)
    return 0
