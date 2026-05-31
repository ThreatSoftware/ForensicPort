"""Live T-Pot monitoring — stats, artifact pull, and malware analysis."""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from dataclasses import dataclass, field as dc_field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from rich import box
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .alerts_cmd import (
    _is_interesting_alert,
    _is_noise_alert,
    _signature,
    _suricata_noise_must_not,
)
from .commands_cmd import CommandRecord, _fetch
from .config import TPotConfig
from .es_client import ESClient, field
from .files_cmd import FileRecord, _records_from_es
from . import ui


@dataclass
class ActivityLine:
    kind: str
    timestamp: str
    source_ip: str
    detail: str
    flags: list[str] = dc_field(default_factory=list)


@dataclass
class LiveState:
    started: float = dc_field(default_factory=time.time)
    polls: int = 0
    total_events: int = 0
    last_total: int = 0
    delta_total: int = 0
    new_files: int = 0
    new_commands: int = 0
    pulled: int = 0
    analyzed: int = 0
    errors: list[str] = dc_field(default_factory=list)
    seen_hashes: set[str] = dc_field(default_factory=set)
    seen_cmds: set[str] = dc_field(default_factory=set)
    analyze_queue: list[str] = dc_field(default_factory=list)
    display_files: list[FileRecord] = dc_field(default_factory=list)
    display_commands: list[CommandRecord] = dc_field(default_factory=list)
    display_activity: list[ActivityLine] = dc_field(default_factory=list)
    honeypot_counts: Counter = dc_field(default_factory=Counter)
    top_ips: Counter = dc_field(default_factory=Counter)


DETAIL_VISIBLE_MAX = 5
DETAIL_FETCH_MAX = 40
DETAIL_SCROLL_SECS = 2.0
DETAIL_REFRESH_SECS = 0.5
TABLE_FRAME = 4  # panel border + table title/header


def _suricata_alert_filters(client: ESClient, lookback: str, external: bool) -> tuple[list, list]:
    """ES filters for actionable Suricata alerts (noise excluded at query time)."""
    filters = client.base_filters(lookback, external)
    filters.append({"term": {"type.keyword": "Suricata"}})
    filters.append({"exists": {"field": "alert.signature"}})
    return filters, _suricata_noise_must_not()


def _snapshot_stats(client: ESClient, lookback: str, external: bool) -> dict:
    filters = client.base_filters(lookback, external)
    data = client.search(
        {"bool": {"filter": filters}},
        size=0,
        aggs={
            "types": {"terms": {"field": "type.keyword", "size": 12}},
            "top_ips": {"terms": {"field": "src_ip.keyword", "size": 8}},
            "files": {
                "filter": {
                    "bool": {
                        "should": [
                            {"term": {"eventid": "cowrie.session.file_download"}},
                            {"term": {"eventid": "cowrie.session.file_upload"}},
                            {"wildcard": {"eventid": "*file*"}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            },
            "commands": {
                "filter": {"wildcard": {"eventid": "cowrie.command*"}},
            },
            "alerts": {
                "filter": {
                    "bool": {
                        "filter": [{"term": {"type.keyword": "Suricata"}}, {"exists": {"field": "alert.signature"}}],
                        "must_not": _suricata_noise_must_not(),
                    }
                }
            },
        },
    )
    ag = data.get("aggregations", {})
    total = data.get("hits", {}).get("total", {})
    total_n = total.get("value", 0) if isinstance(total, dict) else total
    return {
        "total": total_n,
        "files": ag.get("files", {}).get("doc_count", 0),
        "commands": ag.get("commands", {}).get("doc_count", 0),
        "alerts": ag.get("alerts", {}).get("doc_count", 0),
        "types": {b["key"]: b["doc_count"] for b in ag.get("types", {}).get("buckets", [])},
        "top_ips": {b["key"]: b["doc_count"] for b in ag.get("top_ips", {}).get("buckets", [])},
    }


def _extract_activity_ip(client: ESClient, src: dict) -> str:
    ip = client.extract_ip(src)
    if ip:
        return ip
    for key in ("src_ip", "source.ip", "client.ip", "dest_ip"):
        val = field(src, key)
        if val and val != "0.0.0.0":
            return val
    return "—"


def _fetch_recent_activity(
    client: ESClient,
    lookback: str,
    external: bool,
    limit: int = 12,
    *,
    include_files: bool = True,
) -> list[ActivityLine]:
    """Mixed recent feed: commands, alerts, sessions, optional files."""
    lines: list[ActivityLine] = []

    for rec in _fetch(client, lookback, external, interesting_only=False, size=limit):
        lines.append(ActivityLine("cmd", rec.timestamp, rec.source_ip, rec.command, rec.flags))

    alert_filters, noise_should = _suricata_alert_filters(client, lookback, external)
    data = client.search(
        {
            "bool": {
                "filter": alert_filters,
                "must_not": noise_should,
            }
        },
        size=limit * 4,
    )
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        sig = _signature(src)
        if not sig or _is_noise_alert(sig):
            continue
        ip = _extract_activity_ip(client, src)
        # Drop generic alerts with no source IP unless signature looks high-value
        if ip == "—" and not _is_interesting_alert(sig):
            continue
        lines.append(
            ActivityLine(
                "alert",
                field(src, "@timestamp")[:19],
                ip,
                sig,
            )
        )

    sess = client.search(
        {
            "bool": {
                "filter": client.base_filters(lookback, external),
                "should": [
                    {"wildcard": {"eventid": "cowrie.session*"}},
                    {"wildcard": {"eventid": "*login*"}},
                ],
                "minimum_should_match": 1,
            }
        },
        size=8,
    )
    for hit in sess.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        msg = field(src, "message") or field(src, "eventid")
        lines.append(
            ActivityLine(
                "session",
                field(src, "@timestamp")[:19],
                _extract_activity_ip(client, src),
                ui.truncate(msg, 80),
            )
        )

    if include_files:
        for rec in _records_from_es(client, lookback, external)[:6]:
            lines.append(
                ActivityLine(
                    "file",
                    (rec.timestamp or "")[:19],
                    rec.source_ip,
                    rec.display_name or rec.hash,
                )
            )

    lines.sort(
        key=lambda x: (
            x.timestamp,
            x.kind == "cmd",
            _is_interesting_alert(x.detail) if x.kind == "alert" else False,
            x.source_ip != "—",
        ),
        reverse=True,
    )
    # dedupe similar lines
    seen: set[str] = set()
    out: list[ActivityLine] = []
    for line in lines:
        key = f"{line.kind}:{line.timestamp}:{line.detail[:40]}"
        if key in seen:
            continue
        seen.add(key)
        out.append(line)
        if len(out) >= limit:
            break
    return out


def _recent_file_events(client: ESClient, lookback: str, external: bool, limit: int = 30) -> list[FileRecord]:
    return _records_from_es(client, lookback, external)[:limit]


def _recent_interesting_commands(client: ESClient, lookback: str, external: bool, limit: int = 20):
    rows = _fetch(client, lookback, external, interesting_only=True, size=limit)
    return [(r.timestamp, r.source_ip, r.command, r.flags) for r in rows]


def _try_pull(client_config: TPotConfig, rec: FileRecord, out_dir: Path) -> Optional[Path]:
    from .ssh_client import SSHClient, SCPFallback

    local = out_dir / (rec.hash or Path(rec.remote_path).name or "sample")
    try:
        with SSHClient(client_config) as ssh:
            paths = [rec.remote_path] if rec.remote_path else []
            if rec.hash:
                paths = paths or ssh.find_by_hash(rec.hash)
            if not paths:
                return None
            ssh.download(paths[0], local)
            return local
    except RuntimeError:
        if rec.remote_path and SCPFallback.pull(client_config, rec.remote_path, local):
            return local
    except Exception:
        return None
    return None


def _analyze_target_light(path_or_cmd: str, out_dir: Path) -> None:
    """Fast in-loop analysis — no C2 probe/fetch (avoids blocking ES polling)."""
    from .forensics.analyze_pipeline import run_pipeline

    out_dir.mkdir(parents=True, exist_ok=True)
    is_file = Path(path_or_cmd).is_file()
    report = run_pipeline(
        path_or_cmd,
        out_dir,
        fetch=False,
        probe=False,
        on_step=None,
    )
    stem = Path(path_or_cmd).stem if is_file else hashlib.sha256(path_or_cmd.encode()).hexdigest()[:12]
    report_path = out_dir / f"{stem}_live.json"
    report_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n")


def _short_error(exc: Exception | str) -> str:
    msg = str(exc)
    if "RemoteDisconnected" in msg or "Connection aborted" in msg:
        return "ES connection dropped (retried automatically)"
    return msg[:80]


def _term_size() -> tuple[int, int]:
    h = ui.console.size.height or 24
    w = ui.console.size.width or 80
    return max(24, h), max(80, w)


def _layout_heights(include_files: bool) -> dict:
    """Fixed 5-row detail tables; remaining terminal space goes to body/activity."""
    term_h, term_w = _term_size()
    files_h = TABLE_FRAME + DETAIL_VISIBLE_MAX if include_files else 0
    cmds_h = TABLE_FRAME + DETAIL_VISIBLE_MAX
    detail_h = files_h + cmds_h
    mid = max(10, term_h - 6 - detail_h)
    body_h = mid * 3 // 5
    activity_h = mid - body_h
    return {
        "body": body_h,
        "activity": activity_h,
        "detail": detail_h,
        "files_h": files_h,
        "cmds_h": cmds_h,
        "activity_rows": max(2, activity_h - 3),
        "cmd_width": max(30, term_w - 58),
    }


def _scroll_offset(count: int, started: float) -> int:
    if count <= DETAIL_VISIBLE_MAX:
        return 0
    return int((time.time() - started) / DETAIL_SCROLL_SECS) % count


def _visible_window(items, offset: int, limit: int = DETAIL_VISIBLE_MAX):
    if not items:
        return []
    if len(items) <= limit:
        return items[:limit]
    return [items[(offset + i) % len(items)] for i in range(limit)]


def _scroll_title(label: str, total: int, offset: int) -> str:
    if total <= DETAIL_VISIBLE_MAX:
        return f"{label} ({total})"
    return f"{label} ({total} · ↻ {(offset % total) + 1}/{total})"


def _pad_table_rows(table: Table, row_count: int, col_count: int) -> None:
    for _ in range(max(0, DETAIL_VISIBLE_MAX - row_count)):
        table.add_row(*(["—"] * col_count))


def _short_path(path: str, max_len: int = 32) -> str:
    if len(path) <= max_len:
        return path
    return "…" + path[-(max_len - 1) :]


def _build_layout(
    state: LiveState,
    snap: dict,
    lookback: str,
    interval: int,
    *,
    output_dir: str = "",
    include_files: bool = True,
) -> Layout:
    heights = _layout_heights(include_files)
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body", size=heights["body"]),
        Layout(name="activity", size=heights["activity"]),
        Layout(name="detail", size=heights["detail"]),
        Layout(name="status", size=3),
    )
    layout["body"].split_row(Layout(name="left"), Layout(name="right"))

    uptime = int(time.time() - state.started)
    header = Text.assemble(
        ("T-Pot Live Monitor", "bold cyan"),
        "  │  ",
        (f"lookback {lookback}", "dim"),
        "  │  ",
        (f"poll {interval}s", "dim"),
        "  │  ",
        (f"uptime {uptime}s", "green"),
    )
    layout["header"].update(Panel(header, border_style="cyan"))

    stats = Table(box=None, expand=True, show_header=False)
    stats.add_row("Polls", str(state.polls))
    total = snap.get("total", 0)
    delta = state.delta_total
    total_label = f"{total:,}" + (f" [green]+{delta:,}[/green]" if delta > 0 else "")
    stats.add_row("ES events", total_label)
    stats.add_row("File events", f"{snap.get('files', 0):,}")
    stats.add_row("Commands", f"{snap.get('commands', 0):,}")
    stats.add_row("Alerts", f"{snap.get('alerts', 0):,}")
    stats.add_row("New (session)", f"{state.new_files} files / {state.new_commands} cmds")
    stats.add_row("Pulled", str(state.pulled))
    stats.add_row("Analyzed", str(state.analyzed))
    stats.add_row("Queued", str(len(state.analyze_queue)))
    layout["left"].update(Panel(stats, title="Live counters", border_style="green"))

    hp = Table(box=None, expand=True)
    hp.add_column("Honeypot", style="cyan")
    hp.add_column("Events", justify="right")
    for name, count in sorted(snap.get("types", {}).items(), key=lambda x: -x[1])[:8]:
        hp.add_row(name, f"{count:,}")

    ip = Table(box=None, expand=True)
    ip.add_column("Source IP", style="yellow")
    ip.add_column("Hits", justify="right")
    for name, count in sorted(snap.get("top_ips", {}).items(), key=lambda x: -x[1])[:5]:
        ip.add_row(name, f"{count:,}")

    layout["right"].split_column(Layout(name="hp_panel"), Layout(name="ip_panel"))
    layout["hp_panel"].update(Panel(hp, title="Honeypots", border_style="yellow"))
    layout["ip_panel"].update(Panel(ip, title="Top source IPs", border_style="yellow"))

    activity = ui.make_table(
        f"Recent activity ({len(state.display_activity)} events)",
        [
            ("Type", {"width": 8, "style": "dim"}),
            ("When", {"width": 19}),
            ("IP", {"width": 15}),
            ("Detail", {"overflow": "fold"}),
        ],
    )

    if state.display_activity:
        for line in state.display_activity[: heights["activity_rows"]]:
            flag = f"[{','.join(line.flags)}] " if line.flags else ""
            activity.add_row(
                line.kind,
                (line.timestamp or "")[:19].replace("T", " "),
                line.source_ip or "—",
                ui.truncate(flag + line.detail, 55),
            )
    else:
        activity.add_row("—", "—", "—", f"No activity in last {lookback}")

    layout["activity"].update(Panel(activity, border_style="blue"))

    if include_files:
        layout["detail"].split_column(
            Layout(name="files_panel", size=heights["files_h"]),
            Layout(name="cmds_panel", size=heights["cmds_h"]),
        )
    else:
        layout["detail"].split_column(Layout(name="cmds_panel", size=heights["cmds_h"]))

    if include_files:
        files_offset = _scroll_offset(len(state.display_files), state.started)
        visible_files = _visible_window(state.display_files, files_offset)
        files_table = Table(
            title=_scroll_title("Recent files", len(state.display_files), files_offset),
            box=box.SIMPLE_HEAVY,
            border_style="magenta",
            expand=True,
            show_lines=False,
        )
        files_table.add_column("When", width=19, no_wrap=True)
        files_table.add_column("IP", width=15, no_wrap=True)
        files_table.add_column("Artifact", overflow="fold")
        if visible_files:
            for rec in visible_files:
                files_table.add_row(
                    (rec.timestamp or "")[:19].replace("T", " "),
                    rec.source_ip or "—",
                    rec.display_name,
                )
            _pad_table_rows(files_table, len(visible_files), 3)
        else:
            files_table.add_row("—", "—", f"No file events in last {lookback}")
            _pad_table_rows(files_table, 1, 3)
        layout["files_panel"].update(Panel(files_table, border_style="magenta", height=heights["files_h"]))

    cmd_width = heights["cmd_width"]
    cmds_offset = _scroll_offset(len(state.display_commands), state.started)
    visible_cmds = _visible_window(state.display_commands, cmds_offset)
    cmds_table = Table(
        title=_scroll_title("Live commands", len(state.display_commands), cmds_offset),
        box=box.SIMPLE_HEAVY,
        border_style="green",
        expand=True,
        show_lines=False,
    )
    cmds_table.add_column("When", width=19, no_wrap=True)
    cmds_table.add_column("IP", width=15, no_wrap=True)
    cmds_table.add_column("Flags", width=14, no_wrap=True)
    cmds_table.add_column("Command", overflow="fold", no_wrap=False, max_width=cmd_width)
    if visible_cmds:
        for rec in visible_cmds:
            flag_str = ",".join(rec.flags) if rec.flags else "—"
            cmds_table.add_row(
                (rec.timestamp or "")[:19].replace("T", " "),
                rec.source_ip or "—",
                flag_str,
                rec.command,
            )
        _pad_table_rows(cmds_table, len(visible_cmds), 4)
    else:
        cmds_table.add_row("—", "—", "—", f"No commands in last {lookback}")
        _pad_table_rows(cmds_table, 1, 4)
    layout["cmds_panel"].update(Panel(cmds_table, border_style="green", height=heights["cmds_h"]))

    status_parts = [
        f"Poll #{state.polls}",
        f"lookback {lookback}",
        f"every {interval}s",
        f"updated {datetime.now(timezone.utc).strftime('%H:%M:%S UTC')}",
    ]
    if state.delta_total > 0:
        status_parts.append(f"+{state.delta_total:,} events")
    if output_dir:
        status_parts.append(f"out: {_short_path(output_dir)}")
    status_parts.append("Ctrl+C stop")
    status = "  │  ".join(status_parts)
    if state.errors:
        status += f"  │  err: {state.errors[-1][:40]}"
    layout["status"].update(Panel(status, border_style="dim", height=3))

    return layout


def _run_poll_cycle(
    state: LiveState,
    client: ESClient,
    config: TPotConfig,
    out_dir: Path,
    lookback: str,
    args,
) -> dict:
    """Fetch ES data, update state, optionally pull/analyze. Returns snapshot dict."""
    snap = _snapshot_stats(client, lookback, args.external)
    new_total = snap.get("total", 0)
    if state.last_total:
        state.delta_total = max(0, new_total - state.last_total)
    else:
        state.delta_total = 0
    state.last_total = new_total
    state.total_events = new_total
    state.honeypot_counts = Counter(snap.get("types", {}))
    state.top_ips = Counter(snap.get("top_ips", {}))

    include_files = not getattr(args, "no_poll_files", False)
    try:
        state.display_activity = _fetch_recent_activity(
            client, lookback, args.external, min(args.limit, 12), include_files=include_files
        )
    except Exception as exc:
        state.errors.append(f"activity feed: {_short_error(exc)}")

    files: list[FileRecord] = []
    fetch_n = max(args.limit, DETAIL_FETCH_MAX)
    if include_files:
        files = _recent_file_events(client, lookback, args.external, fetch_n)
    state.display_files = files[:DETAIL_FETCH_MAX]

    cmds = _recent_interesting_commands(client, lookback, args.external, args.limit)
    state.display_commands = _fetch(
        client, lookback, args.external, interesting_only=False, size=DETAIL_FETCH_MAX
    )

    if not getattr(args, "no_poll_files", False):
        for rec in files:
            key = rec.hash or rec.id
            if not key or key in state.seen_hashes:
                continue
            state.seen_hashes.add(key)
            state.new_files += 1
            if args.pull:
                local = _try_pull(config, rec, out_dir / "samples")
                if local:
                    state.pulled += 1
                    if args.analyze:
                        state.analyze_queue.append(str(local))
                else:
                    state.errors.append(f"pull failed: {rec.display_name}")

    for ts, ip, cmd, flags in cmds:
        key = hashlib.sha256(f"{ip}:{cmd}".encode()).hexdigest()[:16]
        if key in state.seen_cmds:
            continue
        state.seen_cmds.add(key)
        state.new_commands += 1
        if args.analyze:
            state.analyze_queue.append(cmd)

    if state.analyze_queue:
        target = state.analyze_queue.pop(0)
        try:
            _analyze_target_light(target, out_dir / "analysis")
            state.analyzed += 1
        except Exception as exc:
            state.errors.append(f"analyze: {_short_error(exc)}")

    if len(state.errors) > 15:
        state.errors = state.errors[-15:]

    return snap


def _write_live_summary(out_dir: Path, state: LiveState) -> None:
    summary = out_dir / "live_summary.json"
    summary.write_text(
        json.dumps(
            {
                "polls": state.polls,
                "new_files": state.new_files,
                "new_commands": state.new_commands,
                "pulled": state.pulled,
                "analyzed": state.analyzed,
                "errors": state.errors[-10:],
            },
            indent=2,
        )
        + "\n"
    )


def cmd_live_watch(args, config: TPotConfig) -> int:
    client = ESClient(config)
    state = LiveState()
    out_dir = Path(args.output or config.output_dir) / "live"
    out_dir.mkdir(parents=True, exist_ok=True)

    lookback = args.lookback
    interval = max(3, args.interval)
    out_str = str(out_dir.resolve())

    # Prime first poll so activity table has data on first paint
    state.polls = 1
    try:
        snap = _run_poll_cycle(state, client, config, out_dir, lookback, args)
    except Exception as exc:
        state.errors.append(_short_error(exc))
        snap = {"total": 0, "files": 0, "commands": 0, "alerts": 0, "types": {}, "top_ips": {}}

    include_files = not getattr(args, "no_poll_files", False)

    def _render() -> Layout:
        return _build_layout(
            state, snap, lookback, interval, output_dir=out_str, include_files=include_files
        )

    try:
        with Live(
            _render(),
            console=ui.console,
            refresh_per_second=4,
            screen=not args.no_clear,
            transient=False,
        ) as live:
            next_poll = time.monotonic() + interval
            while True:
                live.update(_render())
                now = time.monotonic()
                sleep_for = min(DETAIL_REFRESH_SECS, max(0.05, next_poll - now))
                time.sleep(sleep_for)
                if time.monotonic() < next_poll:
                    continue
                state.polls += 1
                try:
                    snap = _run_poll_cycle(state, client, config, out_dir, lookback, args)
                except Exception as exc:
                    state.errors.append(_short_error(exc))
                next_poll = time.monotonic() + interval
    except KeyboardInterrupt:
        ui.console.print()
        ui.success(
            f"Stopped — {state.new_files} new files, {state.new_commands} commands, "
            f"{state.pulled} pulled, {state.analyzed} analyzed"
        )
        _write_live_summary(out_dir, state)
        ui.info(f"Summary → {(out_dir / 'live_summary.json').resolve()}")
        return 0


def cmd_live_stats(args, config: TPotConfig) -> int:
    """One-shot live snapshot (non-interactive)."""
    client = ESClient(config)
    snap = _snapshot_stats(client, args.lookback, args.external)
    files = _recent_file_events(client, args.lookback, args.external, 10)
    cmds = _recent_interesting_commands(client, args.lookback, args.external, 10)

    if args.json:
        from dataclasses import asdict

        ui.console.print_json(
            json.dumps(
                {
                    "stats": snap,
                    "recent_files": [asdict(f) for f in files],
                    "recent_commands": cmds,
                },
                indent=2,
            )
        )
        return 0

    ui.banner("Live Snapshot", config.url)
    table = ui.make_table("Current activity", [("Metric", {}), ("Value", {"justify": "right"})])
    table.add_row("Events", f"{snap['total']:,}")
    table.add_row("File downloads", f"{snap['files']:,}")
    table.add_row("Cowrie commands", f"{snap['commands']:,}")
    table.add_row("Suricata alerts", f"{snap.get('alerts', 0):,}")
    ui.console.print(table)

    activity = _fetch_recent_activity(client, args.lookback, args.external, 10)
    if activity:
        at = ui.make_table(
            "Recent activity",
            [("Type", {"width": 8}), ("When", {"width": 20}), ("IP", {"width": 16}), ("Detail", {})],
        )
        for line in activity[:8]:
            at.add_row(line.kind, line.timestamp[:19], line.source_ip or "—", ui.truncate(line.detail, 60))
        ui.console.print(at)

    if files:
        ft = ui.make_table("Recent files", [("When", {"width": 20}), ("IP", {"width": 16}), ("Hash", {})])
        for f in files[:8]:
            ft.add_row(f.timestamp[:19], f.source_ip or "—", ui.truncate(f.display_name, 32))
        ui.console.print(ft)

    if cmds:
        ct = ui.make_table("Interesting commands", [("When", {"width": 20}), ("IP", {}), ("Flags", {"width": 14}), ("Cmd", {})])
        for ts, ip, cmd, flags in cmds[:8]:
            ct.add_row(ts[:19], ip, ",".join(flags), ui.truncate(cmd, 60))
        ui.console.print(ct)
    return 0
