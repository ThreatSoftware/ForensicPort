#!/usr/bin/env python3
"""Unified IOC and address extraction from binaries, commands, and text."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .payload_analyst import classify_strings, decode_ip_variants, extract_and_decode_ips, extract_structured_strings
from .shell_deobfuscator import deobfuscate
from .endpoint_extractor import extract_endpoints


@dataclass
class IOCBundle:
    source: str = ""
    source_type: str = "text"
    sha256: str = ""
    ips: list[str] = field(default_factory=list)
    obfuscated_ips: dict = field(default_factory=dict)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ports: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)
    crypto_hints: list[str] = field(default_factory=list)
    config_keys: list[str] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)
    deobfuscated: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    def merge(self, other: "IOCBundle") -> None:
        for attr in (
            "ips", "urls", "domains", "ports", "paths", "endpoints",
            "credentials", "crypto_hints", "config_keys", "source_files",
        ):
            seen = set(getattr(self, attr))
            for val in getattr(other, attr):
                if val not in seen:
                    getattr(self, attr).append(val)
                    seen.add(val)
        self.obfuscated_ips.update(other.obfuscated_ips)


def _domains_from_urls(urls: list[str]) -> list[str]:
    out: set[str] = set()
    for url in urls:
        m = re.match(r"https?://([^/:]+)", url)
        if m:
            out.add(m.group(1))
    return sorted(out)


def _collect_from_text(text: str) -> IOCBundle:
    bundle = IOCBundle(source_type="text")
    bundle.ips = sorted(
        set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
        - {"0.0.0.0", "127.0.0.1", "255.255.255.255"}
    )
    bundle.urls = sorted(set(re.findall(r"https?://[^\s<>\"'|]+", text)))
    bundle.domains = _domains_from_urls(bundle.urls)
    bundle.paths = sorted(set(re.findall(r"/(?:tmp|var|dev|home|root|etc|usr|opt)/[^\s<>\"']+", text)))
    bundle.ports = sorted(set(re.findall(r"(?<![\d.])(?:6\d{4}|5\d{4}|4\d{4}|3\d{4}|22|443|80|8080)(?![\d.])", text)))

    for raw in re.findall(r"\b0?[xX]?[\da-fA-F]{1,3}(?:\.0?[\da-fA-F]{1,3}){3}\b", text):
        dec = decode_ip_variants(raw)
        if dec:
            bundle.obfuscated_ips[raw] = dec
            for _, ip in dec:
                if ip not in bundle.ips:
                    bundle.ips.append(ip)
    bundle.ips = sorted(set(bundle.ips))
    return bundle


def extract_iocs_from_command(command: str) -> IOCBundle:
    clean, _ = deobfuscate(command)
    bundle = _collect_from_text(command)
    bundle.source = command[:500]
    bundle.source_type = "command"
    bundle.deobfuscated = clean
    if clean != command:
        extra = _collect_from_text(clean)
        bundle.merge(extra)
    return bundle


def extract_iocs_from_file(path: str) -> IOCBundle:
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)

    raw = Path(path).read_bytes()
    bundle = IOCBundle(
        source=path,
        source_type="file",
        sha256=hashlib.sha256(raw).hexdigest(),
    )

    analyze_path = path
    ftype = subprocess.getoutput(f"file -b {path!r}")
    if "UPX" in ftype.upper():
        unpacked = f"{path}.unpacked"
        subprocess.run(["upx", "-d", "-o", unpacked, path], capture_output=True)
        if os.path.isfile(unpacked):
            analyze_path = unpacked

    strings = extract_structured_strings(analyze_path)
    classified = classify_strings(strings)
    ip_map = extract_and_decode_ips(strings)

    bundle.ips = sorted(set(classified["c2_ips"]))
    bundle.urls = sorted(set(classified["c2_urls"]))
    bundle.ports = sorted(set(classified["c2_ports"]))
    bundle.paths = sorted(set(classified["paths"]))[:50]
    bundle.credentials = sorted(set(classified["credentials"]))[:40]
    bundle.crypto_hints = sorted(set(classified["crypto_hints"]))[:30]
    bundle.config_keys = sorted(set(classified["config_keys"]))[:40]
    bundle.source_files = sorted(set(classified["source_files"]))[:30]
    bundle.domains = _domains_from_urls(bundle.urls)
    bundle.obfuscated_ips = {k: v for k, v in ip_map.items()}
    bundle.endpoints = extract_endpoints(analyze_path)[:100]

    for raw, decodings in ip_map.items():
        for _, decoded in decodings:
            if decoded not in bundle.ips:
                bundle.ips.append(decoded)
    bundle.ips = sorted(set(bundle.ips))
    return bundle


def extract_iocs(target: str) -> IOCBundle:
    if os.path.isfile(target):
        return extract_iocs_from_file(target)
    return extract_iocs_from_command(target)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <file|command>")
        raise SystemExit(1)
    print(json.dumps(extract_iocs(sys.argv[1]).to_dict(), indent=2))
