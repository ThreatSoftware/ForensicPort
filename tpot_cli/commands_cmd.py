"""Cowrie commands and attack listing."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import asdict, dataclass

from .config import TPotConfig
from .es_client import ESClient
from . import ui


@dataclass
class CommandRecord:
    timestamp: str
    source_ip: str
    command: str
    eventid: str
    flags: list[str]


FLAG_RULES = [
    ("reverse_shell", lambda c: "/dev/tcp" in c or "bash -i" in c),
    ("download", lambda c: "wget" in c or "curl" in c or "GET /" in c),
    ("file_transfer", lambda c: "scp" in c or "sftp" in c),
    ("encoded", lambda c: bool(re.search(r"[A-Za-z0-9+/=]{80,}", c))),
    ("upx_probe", lambda c: "upx" in c.lower() or "echoQtd" in c),
    ("mirai", lambda c: "busybox" in c.lower() and "test" in c.lower()),
    ("bot_fp", lambda c: "shell_test" in c.lower()),
    ("redis", lambda c: "redis" in c.lower() or ":6379" in c),
]


def _flags(cmd: str) -> list[str]:
    return [name for name, fn in FLAG_RULES if fn(cmd)]


def _fetch(client: ESClient, lookback: str, external: bool, interesting_only: bool, size: int) -> list[CommandRecord]:
    filters = client.base_filters(lookback, external)
    data = client.search(
        {
            "bool": {
                "filter": filters,
                "should": [
                    {"wildcard": {"eventid": "cowrie.command*"}},
                    {"exists": {"field": "input"}},
                ],
                "minimum_should_match": 1,
            }
        },
        size=size,
    )
    seen: set[str] = set()
    rows: list[CommandRecord] = []
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        cmd = client.extract_command(src)
        if not cmd:
            continue
        ip = client.extract_ip(src)
        flags = _flags(cmd)
        if interesting_only and not flags:
            continue
        key = (ip, cmd)
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            CommandRecord(
                timestamp=src.get("@timestamp", "")[:19],
                source_ip=ip,
                command=cmd,
                eventid=src.get("eventid", ""),
                flags=flags,
            )
        )
    return rows


def cmd_commands(args, config: TPotConfig) -> int:
    ui.banner("Cowrie Commands", f"lookback {args.lookback}")
    client = ESClient(config)
    rows = _fetch(client, args.lookback, args.external, args.interesting, args.limit)

    if args.json:
        ui.console.print(json.dumps([asdict(r) for r in rows], indent=2))
        return 0

    if not rows:
        ui.info("No commands in this window.")
        return 0

    table = ui.make_table(
        f"Commands ({len(rows)} unique)" + (" — interesting only" if args.interesting else ""),
        [
            ("#", {"width": 4, "style": "dim"}),
            ("When", {"width": 20}),
            ("Source IP", {"width": 16}),
            ("Flags", {"width": 18}),
            ("Command", {"overflow": "fold"}),
        ],
    )
    for i, r in enumerate(rows[: args.limit], 1):
        flag_str = ",".join(r.flags) if r.flags else "—"
        table.add_row(
            str(i),
            r.timestamp.replace("T", " "),
            r.source_ip,
            f"[yellow]{flag_str}[/yellow]" if r.flags else "—",
            ui.truncate(r.command, 120),
        )
    ui.console.print(table)

    if args.top:
        ctr = Counter()
        for hit in ESClient(config).search(
            {"bool": {"filter": client.base_filters(args.lookback, args.external),
                      "wildcard": {"eventid": "cowrie.command*"}}},
            size=2000,
        ).get("hits", {}).get("hits", []):
            cmd = client.extract_command(hit.get("_source", {}))
            if cmd:
                ctr[cmd] += 1
        top = ui.make_table("Top Commands", [("#", {"width": 4}), ("Count", {"justify": "right"}), ("Command", {})])
        for i, (cmd, n) in enumerate(ctr.most_common(args.top), 1):
            top.add_row(str(i), str(n), ui.truncate(cmd, 100))
        ui.console.print(top)
    return 0
