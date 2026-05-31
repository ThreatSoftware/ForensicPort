"""Fast bounded string extraction for large binaries."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

DEFAULT_STRINGS_TIMEOUT = 25
DEFAULT_MAX_LINES = 8000
DEFAULT_MIN_LEN = 8


def fast_strings(
    path: str | Path,
    *,
    min_len: int = DEFAULT_MIN_LEN,
    max_lines: int = DEFAULT_MAX_LINES,
    timeout: int = DEFAULT_STRINGS_TIMEOUT,
) -> list[str]:
    """Extract printable strings with a line cap and subprocess timeout."""
    path = Path(path)
    if not path.is_file():
        return []
    try:
        proc = subprocess.run(
            ["strings", f"-n{min_len}", str(path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return []
    except FileNotFoundError:
        return []
    lines = proc.stdout.splitlines()
    if len(lines) > max_lines:
        return lines[:max_lines]
    return lines


def interesting_strings(lines: list[str], limit: int = 30) -> list[str]:
    pat = re.compile(r"http|/linux|/windows|password|aes|p2p|c2|socket|redis|ssh", re.I)
    return [s for s in lines if pat.search(s)][:limit]


def quick_file_type(path: str | Path) -> str:
    try:
        proc = subprocess.run(
            ["file", "-b", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return "unknown"
