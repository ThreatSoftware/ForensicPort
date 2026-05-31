"""Forensic analysis subcommands."""

from __future__ import annotations

import asyncio
import io
import sys
from contextlib import redirect_stdout

from .config import TPotConfig
from . import ui


def _run_async(coro):
    return asyncio.run(coro)


def cmd_forensic(args, config: TPotConfig) -> int:
    from .forensics.malware_forensics import MalwareForensics

    ui.banner("Malware Forensics", args.target)
    f = MalwareForensics()
    if __import__("os").path.exists(args.target):
        f.analyze_file(args.target)
    else:
        f.command = args.target
        f.extract_from_command()
    ui.console.print(f.generate_report())
    return 0


def cmd_analyst(args, config: TPotConfig) -> int:
    from .forensics.universal_analyst import UniversalMalwareAnalyst

    ui.banner("Universal Analyst", args.target[:80])
    UniversalMalwareAnalyst(args.target).run()
    return 0


def cmd_deobfuscate(args, config: TPotConfig) -> int:
    from .forensics.shell_deobfuscator import deobfuscate

    ui.banner("Shell Deobfuscator", "")
    clean, steps = deobfuscate(args.command)
    table = ui.make_table("Result", [("Field", {}), ("Value", {"overflow": "fold"})])
    table.add_row("Original", args.command)
    table.add_row("Cleaned", clean)
    table.add_row("Steps", ", ".join(steps) or "—")
    ui.console.print(table)
    return 0


def cmd_payload(args, config: TPotConfig) -> int:
    from .forensics.payload_analyst import analyze

    ui.banner("Payload Analyst", args.file)
    analyze(args.file)
    return 0


def cmd_endpoints(args, config: TPotConfig) -> int:
    from .forensics.endpoint_extractor import extract_endpoints

    ui.banner("Endpoint Extractor", args.file)
    eps = extract_endpoints(args.file)
    table = ui.make_table(f"Paths ({len(eps)})", [("#", {"width": 4}), ("Endpoint", {})])
    for i, e in enumerate(eps, 1):
        table.add_row(str(i), e)
    ui.console.print(table)
    return 0
