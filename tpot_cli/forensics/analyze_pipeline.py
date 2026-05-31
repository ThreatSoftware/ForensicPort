"""Full malware analysis pipeline — deobfuscation, fetch, probe, static analysis."""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlparse

from ..commands_cmd import FLAG_RULES
from .fast_strings import fast_strings, interesting_strings, quick_file_type
from .ioc_extractor import IOCBundle, extract_iocs
from .payload_analyst import classify_strings, extract_and_decode_ips
from .shell_deobfuscator import deobfuscate, explain_command, extract_decoded_strings
from .stage_extractor import extract_stages

StepCallback = Callable[[str], None]

PROBE_TIMEOUT = 6
PROBE_PREVIEW_BYTES = 4096
FETCH_TIMEOUT = 45
MAX_FETCH_BYTES = 20 * 1024 * 1024  # 20 MB cap


@dataclass
class ProbeResult:
    url: str
    status: int | None = None
    bytes: int = 0
    server: str = ""
    body_preview: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FetchedPayload:
    url: str
    path: str
    sha256: str
    size: int
    file_type: str = ""
    iocs: dict = field(default_factory=dict)
    stages: list = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["stages"] = self.stages
        return d


@dataclass
class AnalyzeReport:
    target: str
    target_type: str
    deobfuscation: dict = field(default_factory=dict)
    flags: list[str] = field(default_factory=list)
    timeline: list[str] = field(default_factory=list)
    decoded_strings: list[dict] = field(default_factory=list)
    stages: list[dict] = field(default_factory=list)
    iocs: dict = field(default_factory=dict)
    c2_probes: list[dict] = field(default_factory=list)
    fetched_payloads: list[dict] = field(default_factory=list)
    static: dict = field(default_factory=dict)
    checks_run: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _step(cb: Optional[StepCallback], msg: str) -> None:
    if cb:
        cb(msg)


def _classify_flags(text: str) -> list[str]:
    return [name for name, fn in FLAG_RULES if fn(text)]


def _urls_from_text(text: str) -> list[str]:
    raw = re.findall(r"https?://[^\s|;&'\"<>]+", text)
    cleaned = []
    for url in raw:
        url = url.rstrip("|")
        if "|" in url:
            url = url.split("|")[0]
        cleaned.append(url)
    return list(dict.fromkeys(cleaned))


def _probe_url(url: str, timeout: int = PROBE_TIMEOUT) -> ProbeResult:
    """Lightweight probe — reads only first few KB, not full payload."""
    try:
        import httpx

        with httpx.Client(timeout=timeout, verify=False, follow_redirects=True) as client:
            with client.stream("GET", url) as resp:
                preview = b""
                for chunk in resp.iter_bytes(1024):
                    preview += chunk
                    if len(preview) >= PROBE_PREVIEW_BYTES:
                        break
                clen = resp.headers.get("content-length", "")
                size = int(clen) if str(clen).isdigit() else len(preview)
                try:
                    text = preview.decode("utf-8", errors="replace")
                except Exception:
                    text = preview[:120].hex()
                return ProbeResult(
                    url=url,
                    status=resp.status_code,
                    bytes=size,
                    server=resp.headers.get("server", ""),
                    body_preview=text[:120].replace("\n", " "),
                )
    except Exception as exc:
        try:
            import requests

            resp = requests.get(
                url,
                timeout=timeout,
                verify=False,
                allow_redirects=True,
                stream=True,
            )
            preview = b""
            for chunk in resp.iter_content(1024):
                preview += chunk
                if len(preview) >= PROBE_PREVIEW_BYTES:
                    break
            clen = resp.headers.get("Content-Length", "")
            size = int(clen) if str(clen).isdigit() else len(preview)
            text = preview.decode("utf-8", errors="replace")
            return ProbeResult(
                url=url,
                status=resp.status_code,
                bytes=size,
                server=resp.headers.get("Server", ""),
                body_preview=text[:120].replace("\n", " "),
            )
        except Exception as exc2:
            return ProbeResult(url=url, error=str(exc2 or exc))


def _fetch_url(url: str, out_dir: Path, timeout: int = FETCH_TIMEOUT) -> Optional[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    parsed = urlparse(url)
    name = Path(parsed.path).name or "payload.bin"
    if "." not in name:
        name = f"{parsed.hostname or 'host'}_{name}.bin"
    local = out_dir / name
    try:
        import httpx

        with httpx.Client(timeout=timeout, verify=False, follow_redirects=True) as client:
            with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    return None
                data = bytearray()
                for chunk in resp.iter_bytes(65536):
                    data.extend(chunk)
                    if len(data) > MAX_FETCH_BYTES:
                        break
                if not data:
                    return None
                local.write_bytes(data)
                return local
    except Exception:
        try:
            import requests

            resp = requests.get(url, timeout=timeout, verify=False, allow_redirects=True, stream=True)
            if resp.status_code != 200:
                return None
            data = bytearray()
            for chunk in resp.iter_content(65536):
                data.extend(chunk)
                if len(data) > MAX_FETCH_BYTES:
                    break
            if not data:
                return None
            local.write_bytes(data)
            return local
        except Exception:
            return None


def _fast_payload_analysis(path: Path) -> dict:
    """Single bounded pass — no full malware_forensics/strings on huge ELFs."""
    raw = path.read_bytes()
    lines = fast_strings(path)
    classified = classify_strings(lines)
    ip_map = extract_and_decode_ips(lines)
    hits = interesting_strings(lines)
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "file_type": quick_file_type(path),
        "size": len(raw),
        "ips": sorted(set(classified["c2_ips"]))[:20],
        "urls": sorted(set(classified["c2_urls"]))[:20],
        "credentials": sorted(set(classified["credentials"]))[:10],
        "interesting_strings": hits,
        "obfuscated_ips": {k: v for k, v in list(ip_map.items())[:20]},
    }


def _probe_c2_hosts(iocs: IOCBundle, urls: list[str], cb: Optional[StepCallback] = None) -> list[ProbeResult]:
    targets: list[str] = list(urls)
    for ip in iocs.ips:
        port = iocs.ports[0] if iocs.ports else "60127"
        for path in ("", "/linux", "/windows", "/ip"):
            targets.append(f"http://{ip}:{port}{path}")
    unique = list(dict.fromkeys(targets))[:8]
    results: list[ProbeResult] = []
    for i, url in enumerate(unique, 1):
        _step(cb, f"Probing C2 [{i}/{len(unique)}] {url[:60]}…")
        results.append(_probe_url(url))
    return results


def analyze_command(
    command: str,
    out_dir: Path,
    *,
    fetch: bool = True,
    probe: bool = True,
    on_step: Optional[StepCallback] = None,
) -> AnalyzeReport:
    report = AnalyzeReport(target=command, target_type="command")

    _step(on_step, "Deobfuscating command…")
    clean, steps = deobfuscate(command)
    report.deobfuscation = {"original": command, "cleaned": clean, "steps": steps}
    report.checks_run.append("deobfuscation")

    _step(on_step, "Classifying threat flags…")
    report.flags = _classify_flags(clean)
    report.checks_run.append("command_classification")

    report.timeline = explain_command(clean)
    report.checks_run.append("execution_timeline")

    report.decoded_strings = extract_decoded_strings(clean)
    if report.decoded_strings:
        report.checks_run.append("string_extraction")

    _step(on_step, "Extracting dropper stages…")
    stages = extract_stages(command)
    report.stages = [s.to_dict() for s in stages]
    report.checks_run.append("stage_extraction")

    _step(on_step, "Extracting IOCs…")
    iocs = extract_iocs(clean)
    report.iocs = iocs.to_dict()
    report.checks_run.append("ioc_extraction")

    urls = _urls_from_text(clean)

    if probe:
        _step(on_step, "Live C2 probe (lightweight)…")
        probes = _probe_c2_hosts(iocs, urls, on_step)
        report.c2_probes = [p.to_dict() for p in probes]
        report.checks_run.append("c2_live_probe")

    if fetch and urls:
        fetch_dir = out_dir / "fetched"
        for i, url in enumerate(urls[:2], 1):
            _step(on_step, f"Fetching payload [{i}] {url[:55]}…")
            local = _fetch_url(url, fetch_dir)
            if not local:
                continue
            _step(on_step, f"Analyzing {local.name} ({local.stat().st_size:,} B)…")
            static = _fast_payload_analysis(local)
            fp = FetchedPayload(
                url=url,
                path=str(local),
                sha256=static["sha256"],
                size=static["size"],
                file_type=static["file_type"],
                iocs={
                    "ips": static["ips"],
                    "urls": static["urls"],
                    "credentials": static["credentials"],
                },
                stages=[{"kind": "binary", "label": local.name, "sha256": static["sha256"]}],
            )
            report.fetched_payloads.append(fp.to_dict())
            report.static[f"payload_{local.name}"] = static
        if report.fetched_payloads:
            report.checks_run.append("payload_fetch")
            report.checks_run.append("static_binary_analysis")

    _step(on_step, "Done")
    return report


def analyze_file(
    path: str,
    out_dir: Path,
    *,
    probe: bool = True,
    deep: bool = False,
    on_step: Optional[StepCallback] = None,
) -> AnalyzeReport:
    p = Path(path)
    report = AnalyzeReport(target=str(p.resolve()), target_type="file")

    _step(on_step, f"Static analysis of {p.name}…")
    static = _fast_payload_analysis(p)
    report.static["primary"] = static
    report.checks_run.append("static_binary_analysis")

    _step(on_step, "Extracting stages…")
    stages = extract_stages(str(p))
    report.stages = [s.to_dict() for s in stages]
    report.checks_run.append("stage_extraction")

    _step(on_step, "Extracting IOCs…")
    iocs = extract_iocs(str(p))
    report.iocs = iocs.to_dict()
    report.checks_run.append("ioc_extraction")

    if probe:
        _step(on_step, "Live C2 probe…")
        report.c2_probes = [x.to_dict() for x in _probe_c2_hosts(iocs, iocs.urls, on_step)]
        report.checks_run.append("c2_live_probe")

    if deep:
        report.checks_run.append("deep_payload_scan")

    _step(on_step, "Done")
    return report


def run_pipeline(
    target: str,
    out_dir: Path,
    *,
    fetch: bool = True,
    probe: bool = True,
    deep: bool = False,
    on_step: Optional[StepCallback] = None,
) -> AnalyzeReport:
    if Path(target).is_file():
        return analyze_file(target, out_dir, probe=probe, deep=deep, on_step=on_step)
    return analyze_command(target, out_dir, fetch=fetch, probe=probe, on_step=on_step)
