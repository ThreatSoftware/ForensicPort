"""Orchestrated multi-tool analysis pipeline."""

from __future__ import annotations

from pathlib import Path

from .config import TPotConfig
from . import ui


def run_analyze(args, config: TPotConfig) -> int:
    from .forensics.orchestrator import MalwareOrchestrator

    target = args.target
    ui.banner("Forensic Orchestrator", target)
    out = Path(config.output_dir) / "analysis_results"
    out.mkdir(parents=True, exist_ok=True)
    prev = Path.cwd()
    try:
        import os
        os.chdir(out)
        MalwareOrchestrator(target).run()
    finally:
        import os
        os.chdir(prev)
    ui.success(f"Reports under {out.resolve()}")
    return 0


def cmd_analyze(args, config: TPotConfig) -> int:
    return run_analyze(args, config)
