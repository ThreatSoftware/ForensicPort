#!/usr/bin/env python3
"""
c2_hunter.py — Automated C2/WebUI Vulnerability Hunter
Optimized with httpx, asyncio, and rich for professional forensic probing.
"""

import sys
import os
import asyncio
import httpx
import nmap
import re
import hashlib
import struct
import json
import random
import string
from collections import Counter
from difflib import SequenceMatcher
from datetime import datetime, timezone
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.theme import Theme

# Custom theme for professional output
forensic_theme = Theme({
    "info": "cyan",
    "warning": "yellow",
    "danger": "bold red",
    "success": "bold green",
    "header": "bold magenta",
})

console = Console(theme=forensic_theme)

# ─── Wordlists & Payloads ───────────────────────────────────────────────────

ENDPOINTS = [
    "/", "/index.php", "/admin", "/login", "/api/v1/status", "/.env", 
    "/.git/config", "/robots.txt", "/linux", "/windows", "/payload",
    "/ip", "/nodes", "/peers", "/cmd", "/exec", "/update",
    # Dashboard / Monitoring
    "/dashboard", "/webui", "/ui", "/console", "/manager", "/stats",
    "/metrics", "/status", "/info", "/health", "/grafana", "/kibana",
    "/prometheus", "/portainer", "/traefik/dashboard", "/kubernetes"
]

TRAVERSAL_PAYLOADS = [
    "/../../../etc/passwd", "/..%2F..%2F..%2Fetc%2Fpasswd", "/linux/../../../etc/passwd"
]

CMD_PAYLOADS = [";id", "|id", "`id`", "$(id)"]

# ─── C2 Hunter Engine ────────────────────────────────────────────────────────

class C2Hunter:
    def __init__(self, host, port=60127):
        self.host = host
        self.port = port
        self.base_url = f"http://{host}:{port}"
        self.client = httpx.AsyncClient(
            timeout=5.0, 
            verify=False, 
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (C2-Hunter/2.0)"}
        )
        self.findings = []
        self.baselines = []
        self.endpoint_results = []
        safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
        self.workspace = Path("analysis_results") / f"c2_hunter_{safe_host}_{port}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        self.workspace.mkdir(parents=True, exist_ok=True)

    def body_fingerprint(self, resp):
        content = resp.content or b""
        text = resp.text if resp.encoding or content else ""
        return {
            "code": resp.status_code,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "title": self.extract_title(text),
            "server": resp.headers.get("server", ""),
            "content_type": resp.headers.get("content-type", ""),
            "location": str(resp.url),
            "magic": self.content_magic(content),
            "sample": re.sub(r"\s+", " ", text[:220]).strip() if self.is_text_response(resp, content) else "",
        }

    def is_text_response(self, resp, content):
        ctype = resp.headers.get("content-type", "").lower()
        if any(kind in ctype for kind in ["text", "json", "xml", "html", "javascript"]):
            return True
        if not content:
            return True
        return b"\x00" not in content[:256] and all((b in b"\t\r\n" or 32 <= b < 127) for b in content[:128])

    def content_magic(self, content):
        if content.startswith(b"\x7fELF"):
            return "ELF"
        if content.startswith(b"MZ"):
            return "PE/MZ"
        if content.startswith(b"#!"):
            return "script"
        if content.startswith(b"{") or content.startswith(b"["):
            return "json-like"
        if b"<html" in content[:512].lower():
            return "html"
        return content[:8].hex() if content else "empty"

    def save_response_artifact(self, path, resp):
        content = resp.content or b""
        if not content:
            return None
        name = path.strip("/").replace("/", "_") or "root"
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:80]
        sha256 = hashlib.sha256(content).hexdigest()
        out = self.workspace / f"{name}_{sha256[:12]}.bin"
        meta = self.workspace / f"{name}_{sha256[:12]}.json"
        out.write_bytes(content)
        meta.write_text(json.dumps({
            "url": str(resp.url),
            "status_code": resp.status_code,
            "size": len(content),
            "sha256": sha256,
            "magic": self.content_magic(content),
            "headers": dict(resp.headers),
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }, indent=2))
        return out

    def extract_title(self, text):
        match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        return re.sub(r"\s+", " ", match.group(1)).strip()[:120] if match else ""

    def random_path(self):
        token = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(18))
        return f"/__c2hunter_404_probe_{token}"

    def similarity_to_baseline(self, fp):
        best = 0.0
        best_reason = ""
        for base in self.baselines:
            if fp["sha256"] == base["sha256"]:
                return 1.0, "same body hash as random path"
            if fp["code"] == base["code"] and fp["size"] == base["size"]:
                best = max(best, 0.98)
                best_reason = "same status and size as random path"
            if fp["sample"] and base["sample"]:
                ratio = SequenceMatcher(None, fp["sample"], base["sample"]).ratio()
                if ratio > best:
                    best = ratio
                    best_reason = f"{ratio:.0%} body-sample similarity to random path"
        return best, best_reason

    async def fingerprint_fake_200(self):
        console.print("[info][*] Fingerprinting wildcard / fake-200 behavior...[/info]")
        probes = []
        for _ in range(4):
            try:
                resp = await self.client.get(f"{self.base_url}{self.random_path()}")
                probes.append(self.body_fingerprint(resp))
            except Exception:
                pass
        self.baselines = probes
        if not probes:
            console.print("[warning]  No random-path baseline responses captured.[/warning]")
            return

        table = Table(title="Random Path Baseline", border_style="yellow")
        table.add_column("Code", justify="right")
        table.add_column("Size", justify="right")
        table.add_column("SHA256", style="dim")
        table.add_column("Title / Server")
        for fp in probes:
            table.add_row(str(fp["code"]), f"{fp['size']}B", fp["sha256"][:16], fp["title"] or fp["server"] or "-")
        console.print(table)

        codes = {fp["code"] for fp in probes}
        hashes = {fp["sha256"] for fp in probes}
        if 200 in codes and len(hashes) <= 2:
            self.findings.append("Wildcard fake-200 behavior detected on random paths")
            console.print("[warning]  Target returns 200-like responses for random paths; endpoint hits will be de-duplicated against this baseline.[/warning]")

    async def close(self):
        await self.client.aclose()

    async def probe_endpoint(self, path):
        url = f"{self.base_url}{path}"
        try:
            resp = await self.client.get(url)
            fp = self.body_fingerprint(resp)
            similarity, reason = self.similarity_to_baseline(fp)
            fake = resp.status_code == 404 or similarity >= 0.95
            interesting = not fake and (
                resp.status_code < 400
                or path in ["/linux", "/windows", "/payload", "/cmd", "/exec"]
                or any(x in fp["sample"].lower() for x in ["linux", "windows", "payload", "config", "token", "key", "password"])
            )
            return {
                "path": path,
                "code": resp.status_code,
                "size": fp["size"],
                "sha256": fp["sha256"],
                "title": fp["title"],
                "server": fp["server"],
                "content_type": fp["content_type"],
                "magic": fp["magic"],
                "sample": fp["sample"],
                "final_url": fp["location"],
                "fake": fake,
                "reason": reason,
                "interesting": interesting,
                "headers": dict(resp.headers),
                "artifact": str(self.save_response_artifact(path, resp)) if interesting else "",
            }
        except Exception as e:
            return {"path": path, "error": str(e), "fake": True, "interesting": False}
        return None

    async def phase_http_fuzz(self):
        console.print("[info][*] Enumerating C2 Endpoints...[/info]")
        await self.fingerprint_fake_200()
        tasks = [self.probe_endpoint(p) for p in ENDPOINTS]
        results = await asyncio.gather(*tasks)
        self.endpoint_results = [r for r in results if r]
        
        table = Table(title="HTTP Endpoint Triage", border_style="blue")
        table.add_column("Path", style="cyan")
        table.add_column("Code", style="magenta")
        table.add_column("Size", justify="right")
        table.add_column("SHA256", style="dim")
        table.add_column("Verdict")
        table.add_column("Evidence", overflow="fold")
        
        found = False
        suppressed = 0
        for r in self.endpoint_results:
            if "error" in r:
                continue
            if r["fake"]:
                suppressed += 1
                continue
            verdict = "interesting" if r["interesting"] else "non-404"
            evidence_parts = [f"magic={r['magic']}"]
            if r["server"]:
                evidence_parts.append(f"server={r['server']}")
            if r["content_type"]:
                evidence_parts.append(f"type={r['content_type']}")
            if r["title"]:
                evidence_parts.append(f"title={r['title']}")
            if r["sample"]:
                evidence_parts.append(f"sample={r['sample'][:80]}")
            evidence = " | ".join(evidence_parts) or "-"
            if r.get("artifact"):
                evidence = f"{evidence} | saved={r['artifact']}"
            table.add_row(r["path"], str(r["code"]), f"{r['size']}B", r["sha256"][:12], verdict, evidence)
            if r["interesting"]:
                self.findings.append(f"HTTP {r['path']} -> {r['code']} {r['size']}B sha256={r['sha256'][:16]}")
                if r.get("artifact"):
                    self.findings.append(f"Saved artifact for {r['path']}: {r['artifact']}")
                found = True
        
        if found:
            console.print(table)
        else:
            console.print("[dim]  No non-baseline endpoints found.[/dim]")
        if suppressed:
            console.print(f"[warning]  Suppressed {suppressed} fake/wildcard endpoint hits matching random-path baselines.[/warning]")

        self.print_http_fingerprints()

    def print_http_fingerprints(self):
        real = [r for r in self.endpoint_results if r and not r.get("fake") and "error" not in r]
        fake = [r for r in self.endpoint_results if r and r.get("fake") and "error" not in r]
        if not real and not fake:
            return
        hashes = Counter(r["sha256"] for r in fake + real if r.get("sha256"))
        repeated = [(h, c) for h, c in hashes.items() if c > 1]
        if repeated:
            table = Table(title="Repeated HTTP Body Fingerprints", border_style="yellow")
            table.add_column("SHA256", style="dim")
            table.add_column("Count", justify="right")
            table.add_column("Meaning")
            for h, c in sorted(repeated, key=lambda x: x[1], reverse=True)[:8]:
                table.add_row(h[:16], str(c), "likely default, wildcard, or shared handler")
            console.print(table)

    async def phase_vuln_scan(self):
        console.print("[info][*] Probing for Common Vulnerabilities (Traversal/RCE)...[/info]")

        async def probe_traversal(p):
            try:
                resp = await self.client.get(f"{self.base_url}{p}")
                fp = self.body_fingerprint(resp)
                similarity, _ = self.similarity_to_baseline(fp)
                if similarity < 0.95 and resp.status_code == 200 and ("root:" in resp.text or "bin:" in resp.text):
                    console.print(f"[danger] 🔥 VULNERABILITY: Path Traversal hit at {p}![/danger]")
                    self.findings.append(f"VULN: Path Traversal at {p}")
            except Exception: pass

        async def probe_rce(p, payload):
            try:
                resp = await self.client.get(f"{self.base_url}{p}?cmd={payload}")
                fp = self.body_fingerprint(resp)
                similarity, _ = self.similarity_to_baseline(fp)
                if similarity < 0.95 and any(x in resp.text for x in ["uid=", "gid=", "groups="]):
                    console.print(f"[danger] 🔥 VULNERABILITY: RCE hit at {p}?cmd={payload}![/danger]")
                    self.findings.append(f"VULN: RCE at {p}")
            except Exception: pass

        tasks = [probe_traversal(p) for p in TRAVERSAL_PAYLOADS]
        tasks.extend(probe_rce(p, payload) for p in ["/cmd", "/exec", "/run"] for payload in CMD_PAYLOADS)
        await asyncio.gather(*tasks)

    def phase_port_scan(self):
        console.print("[info][*] Performing Professional Port Scan (Nmap)...[/info]")
        nm = nmap.PortScanner()
        try:
            # Quick scan of likely ports
            ports = "21,22,80,443,3306,6379,8080,60127,60128"
            nm.scan(self.host, ports, arguments="-Pn -sV --version-light -T4")
            
            if self.host in nm.all_hosts():
                table = Table(title=f"Open Ports on {self.host}", border_style="green")
                table.add_column("Port", style="cyan")
                table.add_column("Service", style="magenta")
                table.add_column("State", style="green")
                table.add_column("Product")
                table.add_column("Version")
                
                for proto in nm[self.host].all_protocols():
                    lport = nm[self.host][proto].keys()
                    for port in lport:
                        data = nm[self.host][proto][port]
                        state = data.get('state', '')
                        service = data.get('name', '')
                        product = data.get('product', '')
                        version = data.get('version', '')
                        table.add_row(str(port), service, state, product or "-", version or "-")
                        if state == 'open':
                            self.findings.append(f"Port Open: {port}/{proto} ({service} {product} {version})".strip())
                
                console.print(table)
            else:
                console.print(f"[warning]  Nmap returned no host data for {self.host}.[/warning]")
        except Exception as e:
            console.print(f"[warning] ⚠️  Nmap scan failed: {e}. Falling back to basic scan.[/warning]")

    async def phase_raw_proto(self):
        console.print("[info][*] Probing Raw TCP Protocol...[/info]")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(self.host, self.port), timeout=3.0)
            
            # Send P2PInfect Handshake Magic
            writer.write(b"\x00\x00\x00\x0c\x01\x02\x03\x04")
            await writer.drain()
            
            data = await asyncio.wait_for(reader.read(1024), timeout=3.0)
            if data:
                console.print(f"[success] [+] Protocol Response: {data.hex()[:64]}[/success]")
                self.findings.append(f"Proto Response: {data.hex()[:32]}")
            
            writer.close()
            await writer.wait_closed()
        except Exception:
            console.print("[dim]  Raw protocol probe failed.[/dim]")

    async def run_all(self):
        console.print(Panel.fit(
            f"[bold magenta]C2 HUNTER v2.0[/bold magenta]\n"
            f"[cyan]Target: {self.host}:{self.port}[/cyan]",
            border_style="bold red"
        ))
        
        # Run network-heavy phases concurrently where possible
        await asyncio.gather(
            self.phase_http_fuzz(),
            self.phase_vuln_scan(),
            self.phase_raw_proto()
        )
        
        # Nmap is blocking and synchronous in this library, run it last or in thread
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self.phase_port_scan)

        console.print("\n[header]Summary of Findings[/header]")
        if self.findings:
            for f in self.findings:
                console.print(f" • {f}")
        else:
            console.print(" • No high-confidence findings after fake-200 filtering.")

async def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <host> [port]")
        sys.exit(1)
    
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 60127
    
    hunter = C2Hunter(host, port)
    try:
        await hunter.run_all()
    finally:
        await hunter.close()

if __name__ == "__main__":
    asyncio.run(main())
