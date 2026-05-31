"""File listing and pulling."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.prompt import Confirm, Prompt

from .config import DATA_PATHS, TPotConfig
from .es_client import ESClient, field
from .ssh_client import RemoteFile, SCPFallback, SSHClient
from . import ui


@dataclass
class FileRecord:
    id: str
    timestamp: str
    source_ip: str
    eventid: str
    hash: str
    remote_path: str
    message: str
    honeypot: str
    size: Optional[int] = None
    local_hint: str = ""

    @property
    def display_name(self) -> str:
        return self.hash or Path(self.remote_path).name or self.id


def _records_from_es(client: ESClient, lookback: str, external: bool) -> list[FileRecord]:
    filters = client.base_filters(lookback, external)
    should = [
        {"term": {"eventid": "cowrie.session.file_download"}},
        {"term": {"eventid": "cowrie.session.file_upload"}},
        {"wildcard": {"eventid": "*file*"}},
        {"exists": {"field": "outfile"}},
        {"exists": {"field": "destfile"}},
    ]
    data = client.search(
        {"bool": {"filter": filters, "should": should, "minimum_should_match": 1}},
        size=2000,
    )
    records: list[FileRecord] = []
    seen: set[str] = set()
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        ev = field(src, "eventid")
        shasum = field(src, "shasum", "md5hash", "sha256")
        outfile = field(src, "outfile", "destfile")
        ip = client.extract_ip(src)
        ts = field(src, "@timestamp", "timestamp")
        msg = field(src, "message")[:300]
        hp = field(src, "type") or "Cowrie"
        key = shasum or outfile or hit.get("_id", "")
        if key in seen:
            continue
        seen.add(key)
        remote = ""
        if outfile:
            remote = f"/data/cowrie/{outfile}" if not outfile.startswith("/") else outfile
        elif shasum and "file_download" in ev:
            remote = f"/data/cowrie/dl/{shasum}"
        records.append(
            FileRecord(
                id=hit.get("_id", ""),
                timestamp=ts,
                source_ip=ip,
                eventid=ev,
                hash=shasum,
                remote_path=remote,
                message=msg,
                honeypot=hp,
            )
        )
    return records


def _records_from_ssh(ssh: SSHClient, categories: Optional[list[str]] = None, limit: int = 500) -> list[FileRecord]:
    records: list[FileRecord] = []
    seen: set[str] = set()
    count = 0
    for cat, files in ssh.iter_data_dirs(categories):
        for rf in files:
            if rf.path in seen:
                continue
            seen.add(rf.path)
            records.append(
                FileRecord(
                    id=rf.path,
                    timestamp=datetime.fromtimestamp(rf.mtime).isoformat(),
                    source_ip="",
                    eventid="ssh.filesystem",
                    hash=rf.name if len(rf.name) >= 32 else "",
                    remote_path=rf.path,
                    message=f"{cat} artifact",
                    honeypot=cat,
                    size=rf.size,
                )
            )
            count += 1
            if count >= limit:
                return records
    return records


def cmd_files_list(args, config: TPotConfig) -> int:
    ui.banner("T-Pot Files", f"lookback {args.lookback}" + (" | external only" if args.external else ""))
    client = ESClient(config)
    records = _records_from_es(client, args.lookback, args.external)

    if args.ssh and args.source in ("ssh", "all"):
        try:
            with SSHClient(config) as ssh:
                ssh_records = _records_from_ssh(ssh, categories=_parse_categories(args.category))
                # merge, prefer ssh paths
                by_hash = {r.hash: r for r in records if r.hash}
                for sr in ssh_records:
                    if sr.hash and sr.hash in by_hash:
                        by_hash[sr.hash].remote_path = sr.remote_path
                        by_hash[sr.hash].size = sr.size
                    else:
                        records.append(sr)
        except RuntimeError as exc:
            ui.error(str(exc))
            if args.source == "ssh":
                return 2

    if args.json:
        ui.console.print(json.dumps([asdict(r) for r in records], indent=2))
        return 0

    if not records:
        ui.info("No file artifacts found for this period.")
        ui.info("Tip: use --ssh to browse /data/* on the T-Pot host (requires TPOT_SSH_* creds)")
        return 0

    table = ui.make_table(
        f"Artifacts ({len(records)})",
        [
            ("#", {"style": "dim", "width": 4}),
            ("When", {"width": 20}),
            ("Source IP", {"width": 16}),
            ("Honeypot", {"width": 12}),
            ("Hash / Name", {"width": 20}),
            ("Remote path", {"overflow": "fold"}),
            ("Size", {"justify": "right", "width": 8}),
        ],
    )
    for i, r in enumerate(records, 1):
        sz = f"{r.size:,}" if r.size else "—"
        table.add_row(
            str(i),
            r.timestamp[:19].replace("T", " "),
            r.source_ip or "—",
            r.honeypot,
            ui.truncate(r.display_name, 20),
            ui.truncate(r.remote_path or "—", 50),
            sz,
        )
    ui.console.print(table)
    ui.info("Pull: tpot files pull <hash>   |   tpot files pull --pick")
    return 0


def cmd_files_browse(args, config: TPotConfig) -> int:
    ui.banner("Browse T-Pot Data Dirs", config.ssh_host)
    path = args.path or DATA_PATHS.get(args.category, DATA_PATHS["cowrie_dl"])
    try:
        with SSHClient(config) as ssh:
            files = ssh.list_dir(path)
    except RuntimeError as exc:
        ui.error(str(exc))
        return 2
    if not files:
        ui.info(f"Empty or missing: {path}")
        return 0
    table = ui.make_table(
        path,
        [
            ("#", {"width": 4}),
            ("Name", {"width": 36}),
            ("Size", {"justify": "right", "width": 10}),
            ("Modified", {"width": 20}),
        ],
    )
    for i, f in enumerate(files[: args.limit], 1):
        table.add_row(str(i), f.name, f.size_human, datetime.fromtimestamp(f.mtime).strftime("%Y-%m-%d %H:%M:%S"))
    ui.console.print(table)
    return 0


def cmd_files_pull(args, config: TPotConfig) -> int:
    ui.banner("Pull Artifacts", str(config.output_dir))
    out_dir = Path(args.output or config.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    targets: list[FileRecord] = []
    client = ESClient(config)
    catalog = _records_from_es(client, args.lookback, args.external)

    if args.pick:
        if not catalog:
            catalog = []
            try:
                with SSHClient(config) as ssh:
                    catalog = _records_from_ssh(ssh, limit=100)
            except RuntimeError as exc:
                ui.error(str(exc))
                return 2
        if not catalog:
            ui.error("Nothing to pick from.")
            return 1
        ui.console.print()
        for i, r in enumerate(catalog, 1):
            ui.console.print(f"  [cyan]{i:3}[/cyan]  {r.display_name[:20]:20}  {r.source_ip or '—':16}  {ui.truncate(r.remote_path, 40)}")
        raw = Prompt.ask("Select numbers (comma-separated, ranges ok)", default="1")
        indices = _parse_selection(raw, len(catalog))
        targets = [catalog[i - 1] for i in indices]
    elif args.all:
        targets = catalog
        try:
            with SSHClient(config) as ssh:
                targets = _records_from_ssh(ssh, limit=args.limit)
        except RuntimeError:
            pass
    elif args.hashes:
        want = {h.lower().strip() for h in args.hashes}
        targets = [r for r in catalog if r.hash.lower() in want or r.display_name.lower() in want]
        if not targets:
            targets = [FileRecord("", "", "", "manual", h, f"/data/cowrie/dl/{h}", "", "cowrie_dl") for h in want]
    else:
        ui.error("Specify hash(es), --pick, or --all")
        return 1

    pulled = 0
    try:
        with SSHClient(config) as ssh:
            with ui.download_progress() as progress:
                for rec in targets:
                    paths = [rec.remote_path] if rec.remote_path else []
                    if rec.hash:
                        paths = paths or ssh.find_by_hash(rec.hash)
                    if not paths:
                        ui.error(f"Not found on host: {rec.display_name}")
                        continue
                    remote = paths[0]
                    local = out_dir / Path(remote).name
                    if not local.name or local.name == remote:
                        local = out_dir / (rec.hash or Path(remote).name)
                    tracker = ui.DownloadTracker(progress)
                    try:
                        ssh.download(remote, local, progress=tracker)
                        sha = hashlib.sha256(local.read_bytes()).hexdigest()
                        ui.success(f"{local.name}  ({local.stat().st_size:,} B)  sha256={sha[:16]}…")
                        pulled += 1
                    except Exception as exc:
                        ui.error(f"{remote}: {exc}")
    except RuntimeError as exc:
        ui.error(str(exc))
        ui.info("Fallback: configure TPOT_SSH_USER / TPOT_SSH_PASSWORD (often root + tsec password)")
        for rec in targets:
            if rec.remote_path:
                local = out_dir / Path(rec.remote_path).name
                if SCPFallback.pull(config, rec.remote_path, local):
                    ui.success(f"Pulled via scp: {local}")
                    pulled += 1
        if pulled == 0:
            return 2

    ui.console.print()
    ui.success(f"Pulled {pulled} file(s) → {out_dir.resolve()}")
    return 0 if pulled else 1


def _parse_categories(raw: Optional[str]) -> Optional[list[str]]:
    if not raw or raw == "all":
        return None
    return [c.strip() for c in raw.split(",")]


def _parse_selection(raw: str, max_n: int) -> list[int]:
    out: set[int] = set()
    for part in raw.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            for i in range(int(a), int(b) + 1):
                if 1 <= i <= max_n:
                    out.add(i)
        else:
            i = int(part)
            if 1 <= i <= max_n:
                out.add(i)
    return sorted(out)
