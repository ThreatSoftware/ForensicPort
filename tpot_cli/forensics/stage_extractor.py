#!/usr/bin/env python3
"""Multi-stage dropper chain extraction from shell commands and binaries."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from .shell_deobfuscator import deobfuscate


@dataclass
class Stage:
    index: int
    kind: str  # command, decoded_script, download, binary, unpacked, embedded
    label: str
    content: str = ""
    path: str = ""
    sha256: str = ""
    parent: int = -1
    iocs: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _sha256_file(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _iocs_from_text(text: str) -> dict:
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    urls = sorted(set(re.findall(r"https?://[^\s<>\"'|]+", text)))
    paths = sorted(set(re.findall(r"/(?:tmp|var|dev|home|root|etc|usr|opt)/[^\s<>\"']+", text)))
    domains = sorted(
        set(
            re.findall(
                r"(?:https?://)?([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,})",
                text,
            )
        )
    )
    return {"ips": ips, "urls": urls, "paths": paths, "domains": domains}


def _decode_b64_stages(text: str, parent: int, stages: list[Stage], start_idx: int) -> int:
    idx = start_idx
    for blob in re.findall(r"[a-zA-Z0-9+/=]{40,}", text):
        try:
            raw = base64.b64decode(blob, validate=False)
        except Exception:
            continue
        if len(raw) < 8:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            if raw[:4] in (b"\x7fELF", b"MZ\x90", b"UPX!"):
                stages.append(
                    Stage(
                        index=idx,
                        kind="embedded",
                        label=f"embedded binary ({len(raw)} B)",
                        content=raw[:200].hex() + "…",
                        parent=parent,
                        iocs={},
                    )
                )
                idx += 1
            continue
        if not any(c.isalpha() for c in decoded):
            continue
        stages.append(
            Stage(
                index=idx,
                kind="decoded_script",
                label="base64-decoded payload",
                content=decoded[:2000],
                parent=parent,
                iocs=_iocs_from_text(decoded),
            )
        )
        idx = _decode_b64_stages(decoded, idx - 1, stages, idx)
    return idx


def extract_stages_from_command(command: str) -> list[Stage]:
    stages: list[Stage] = []
    clean, steps = deobfuscate(command)
    stages.append(
        Stage(
            index=0,
            kind="command",
            label="original command",
            content=command,
            iocs=_iocs_from_text(command),
        )
    )
    if clean != command:
        stages.append(
            Stage(
                index=1,
                kind="command",
                label=f"deobfuscated ({', '.join(steps) or 'clean'})",
                content=clean,
                parent=0,
                iocs=_iocs_from_text(clean),
            )
        )

    dl_patterns = [
        (r"(?:wget|curl)\s+[^|;&]+", "download fetch"),
        (r"https?://[^\s|;&'\"]+", "remote URL"),
        (r"\|\s*(?:ba)?sh\b", "pipe to shell"),
        (r"bash\s+-c\s+['\"].+?['\"]", "bash -c wrapper"),
        (r"echo\s+[^\|]+?\|\s*(?:base64\s+-d|openssl)", "pipe decode"),
        (r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", "reverse shell socket"),
        (r">\s*(/tmp/[^\s;]+)", "drop path"),
    ]
    parent = len(stages) - 1
    idx = len(stages)
    for pattern, label in dl_patterns:
        for match in re.finditer(pattern, clean, re.I):
            stages.append(
                Stage(
                    index=idx,
                    kind="download",
                    label=label,
                    content=match.group(0),
                    parent=parent,
                    iocs=_iocs_from_text(match.group(0)),
                )
            )
            idx += 1

    _decode_b64_stages(clean, parent, stages, idx)
    return stages


def extract_stages_from_file(path: str) -> list[Stage]:
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)

    stages: list[Stage] = []
    sha = _sha256_file(path)
    ftype = subprocess.getoutput(f"file -b {path!r}")
    stages.append(
        Stage(
            index=0,
            kind="binary",
            label=Path(path).name,
            path=path,
            sha256=sha,
            content=ftype,
        )
    )

    analyze_path = path
    if "UPX" in ftype.upper() or "upx" in ftype.lower():
        unpacked = f"{path}.unpacked"
        subprocess.run(["upx", "-d", "-o", unpacked, path], capture_output=True)
        if os.path.isfile(unpacked):
            stages.append(
                Stage(
                    index=1,
                    kind="unpacked",
                    label="UPX unpacked stage",
                    path=unpacked,
                    sha256=_sha256_file(unpacked),
                    parent=0,
                )
            )
            analyze_path = unpacked

    strings_out = subprocess.getoutput(f"strings -n 6 {analyze_path!r}")
    string_lines = strings_out.splitlines()[:8000]

    url_hits = sorted(set(re.findall(r"https?://[^\s<>\"']+", strings_out)))
    for i, url in enumerate(url_hits[:10]):
        stages.append(
            Stage(
                index=len(stages),
                kind="download",
                label=f"C2 URL #{i + 1}",
                content=url,
                parent=0,
                iocs=_iocs_from_text(url),
            )
        )

    path_hits = sorted(
        set(
            re.findall(
                r"/(?:tmp|var|dev|home|root|etc|usr|opt|data)/[a-zA-Z0-9/_.-]{2,}",
                strings_out,
            )
        )
    )
    for p in path_hits[:15]:
        if len(p) > 80:
            continue
        stages.append(
            Stage(
                index=len(stages),
                kind="embedded",
                label="embedded path reference",
                content=p,
                parent=0,
                iocs={"paths": [p]},
            )
        )

    for line in string_lines:
        if re.match(r"^[a-zA-Z0-9+/=]{60,}$", line.strip()):
            try:
                raw = base64.b64decode(line.strip(), validate=False)
                if raw[:4] in (b"\x7fELF", b"MZ\x90"):
                    stages.append(
                        Stage(
                            index=len(stages),
                            kind="embedded",
                            label="embedded base64 binary in strings",
                            content=f"{len(raw)} bytes",
                            sha256=hashlib.sha256(raw).hexdigest(),
                            parent=0,
                        )
                    )
            except Exception:
                pass

    return stages


def extract_stages(target: str) -> list[Stage]:
    if os.path.isfile(target):
        return extract_stages_from_file(target)
    return extract_stages_from_command(target)


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <file|command>")
        raise SystemExit(1)
    for s in extract_stages(sys.argv[1]):
        print(json.dumps(s.to_dict(), indent=2))
