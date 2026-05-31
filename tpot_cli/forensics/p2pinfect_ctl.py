#!/usr/bin/env python3
"""
p2pinfect_ctl.py — Professional P2PInfect C2 Interacter.
Uses httpx and rich for high-visibility payload extraction and status checking.
"""

import socket
import sys
import os
import httpx
import time
import asyncio
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

class P2PInfectInteracter:
    def __init__(self, target_host, target_port=60127):
        self.host = target_host
        self.port = target_port
        self.base_url = f"http://{self.host}:{self.port}"
        self.client = httpx.AsyncClient(timeout=10.0, verify=False)

    async def check_status(self):
        console.print(f"[*] Probing C2 Status: [cyan]{self.base_url}[/cyan]")
        try:
            resp = await self.client.get(f"{self.base_url}/")
            console.print(f"[success][+] Root response: {resp.text.strip()}[/success]")
            return True
        except Exception as e:
            console.print(f"[danger][!] Connection failed: {e}[/danger]")
            return False

    async def discover_ip(self):
        console.print("[*] Discovering requester IP via /ip endpoint...")
        try:
            resp = await self.client.get(f"{self.base_url}/ip")
            console.print(f"[success][+] Server sees you as: {resp.text.strip()}[/success]")
        except:
            console.print("[warning][!] /ip endpoint unreachable.[/warning]")

    async def download_payload(self, platform="linux"):
        console.print(f"[*] Attempting to fetch [bold]{platform}[/bold] payload...")
        try:
            resp = await self.client.get(f"{self.base_url}/{platform}")
            if resp.status_code == 200:
                filename = f"captured_{platform}_{int(time.time())}.bin"
                with open(filename, 'wb') as f:
                    f.write(resp.content)
                console.print(f"[success][+] Payload saved to: {filename} ({len(resp.content)} bytes)[/success]")
                return filename
            else:
                console.print(f"[warning][!] Failed to download. Status: {resp.status_code}[/warning]")
        except Exception as e:
            console.print(f"[danger][!] Error: {e}[/danger]")
        return None

    async def simulate_p2p_handshake(self):
        console.print(f"[*] Attempting raw TCP handshake on [cyan]{self.host}:{self.port}[/cyan]...")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(self.host, self.port), timeout=5.0)
            # P2PInfect magic bytes
            writer.write(b"\x00\x00\x00\x0c\x01\x02\x03\x04")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=5.0)
            if data:
                console.print(f"[success][+] Received raw response: {data.hex()[:64]}[/success]")
            writer.close()
            await writer.wait_closed()
        except Exception as e:
            console.print(f"[dim]  Raw handshake failed: {e}[/dim]")

    async def run_all(self):
        if await self.check_status():
            await self.discover_ip()
            await self.download_payload()
            await self.simulate_p2p_handshake()
        await self.client.aclose()

async def main():
    if len(sys.argv) < 2:
        console.print("[danger]Usage: python3 p2pinfect_ctl.py <target_ip>[/danger]")
        sys.exit(1)
    
    target = sys.argv[1]
    interacter = P2PInfectInteracter(target)
    await interacter.run_all()

if __name__ == "__main__":
    asyncio.run(main())
