"""Rich UI helpers."""

from __future__ import annotations

from typing import Any, Iterable, Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, DownloadColumn, Progress, TextColumn, TransferSpeedColumn
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

THEME = Theme(
    {
        "info": "cyan",
        "ok": "bold green",
        "warn": "yellow",
        "err": "bold red",
        "dim": "dim",
        "accent": "bold magenta",
        "header": "bold blue",
    }
)

console = Console(theme=THEME)


def banner(title: str, subtitle: str = "") -> None:
    body = f"[accent]{title}[/accent]"
    if subtitle:
        body += f"\n[dim]{subtitle}[/dim]"
    console.print(Panel(body, border_style="cyan", box=box.ROUNDED))


def error(msg: str) -> None:
    console.print(f"[err]✗[/err] {msg}")


def success(msg: str) -> None:
    console.print(f"[ok]✓[/ok] {msg}")


def info(msg: str) -> None:
    console.print(f"[info]→[/info] {msg}")


def make_table(title: str, columns: list[tuple[str, dict]]) -> Table:
    t = Table(title=title, box=box.SIMPLE_HEAVY, border_style="cyan", show_lines=False, expand=False)
    for name, kwargs in columns:
        t.add_column(name, **kwargs)
    return t


def download_progress() -> Progress:
    return Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        console=console,
    )


class DownloadTracker:
    def __init__(self, progress: Progress):
        self.progress = progress
        self.task = None
        self._total = 0

    def start(self, name: str, total: int) -> None:
        self._total = total
        self.task = self.progress.add_task(name, total=total or None)

    def update(self, done: int, total: int) -> None:
        if self.task is not None:
            self.progress.update(self.task, completed=done)

    def finish(self) -> None:
        if self.task is not None:
            self.progress.update(self.task, completed=self._total or self.progress.tasks[self.task].completed)


def truncate(s: str, n: int = 80) -> str:
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"
