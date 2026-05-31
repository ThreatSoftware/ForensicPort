"""Export combined files + commands snapshot from T-Pot."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .config import TPotConfig
from .es_client import ESClient
from . import files_cmd, commands_cmd, analyze_cmd
from . import ui


def cmd_export(args, config: TPotConfig) -> int:
    ui.banner("T-Pot Export", f"files + commands · lookback {args.lookback}")
    client = ESClient(config)

    file_records = files_cmd._records_from_es(client, args.lookback, args.external)
    if args.ssh:
        try:
            from .ssh_client import SSHClient

            with SSHClient(config) as ssh:
                for sr in files_cmd._records_from_ssh(ssh, limit=args.limit):
                    file_records.append(sr)
        except RuntimeError as exc:
            ui.error(str(exc))

    cmd_rows = commands_cmd._fetch(
        client, args.lookback, args.external, args.interesting, args.limit
    )

    batch = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "lookback": args.lookback,
        "external_only": args.external,
        "files": [asdict(r) for r in file_records],
        "commands": [asdict(r) for r in cmd_rows],
        "ips": sorted({r.source_ip for r in cmd_rows if r.source_ip}),
        "file_hashes": sorted({r.hash for r in file_records if r.hash}),
    }

    out_dir = Path(args.output or config.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = out_dir / f"tpot_export_{ts}.json"
    path.write_text(json.dumps(batch, indent=2, default=str) + "\n")

    summary = ui.make_table(
        "Export Summary",
        [("Type", {}), ("Count", {"justify": "right"})],
    )
    summary.add_row("Files / artifacts", str(len(file_records)))
    summary.add_row("Unique commands", str(len(cmd_rows)))
    summary.add_row("Source IPs", str(len(batch["ips"])))
    ui.console.print(summary)
    ui.success(f"Saved {path}")

    if args.analyze:
        ui.info("Running forensic pipeline on export…")
        class _A:
            target = str(path)
        if args.output:
            config.output_dir = args.output
        return analyze_cmd.run_analyze(_A(), config)

    return 0
