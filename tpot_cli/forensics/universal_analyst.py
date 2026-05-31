#!/usr/bin/env python3
"""
universal_analyst.py — Professional Malware Forensic Analyst
Uses pyelftools, rich, and high-precision pattern matching.
"""

import os
import sys
import re
import base64
import hashlib
import json
import subprocess
import codecs
from elftools.elf.elffile import ELFFile
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree
from rich.theme import Theme

# Professional Forensic Theme
forensic_theme = Theme({
    "info": "cyan",
    "warning": "yellow",
    "danger": "bold red",
    "success": "bold green",
    "header": "bold magenta",
})

console = Console(theme=forensic_theme)

class UniversalMalwareAnalyst:
    def __init__(self, target):
        self.target = target
        self.is_file = os.path.exists(target) and not os.path.isdir(target)
        self.results = {
            "metadata": {},
            "network": {"ips": set(), "urls": set()},
            "capabilities": set(),
            "vulnerabilities": [],
            "artifacts": []
        }

    def deobfuscate_text(self, text):
        """Apply heuristics to deobfuscate shell commands or strings."""
        deobf = text
        # 1. Detect char-mapping
        if "tr " in text and "'" in text:
            match = re.search(r"tr ['\"](.*?)['\"] ['\"](.*?)['\"]", text)
            if match:
                src, dst = match.groups()
                if "a-z" in src and "n-za-m" in dst:
                    deobf = codecs.encode(text, 'rot_13')
                    self.results["artifacts"].append({"type": "ROT13 Command", "raw": text, "deobf": deobf})

        # 2. Detect string joining
        deobf = re.sub(r"['\"]\s*\+\s*['\"]", "", deobf)
        return deobf

    def explain_command_logic(self, cmd):
        """Narrative breakdown of shell command execution steps."""
        explanation = []
        if "exec" in cmd and "/dev/tcp/" in cmd:
            match = re.search(r'exec (\d+)<>/dev/tcp/([\d.]+)/(\d+)', cmd)
            if match:
                fd, ip, port = match.groups()
                explanation.append(f"1. Creates a bi-directional TCP socket on FD {fd} to {ip}:{port}")
        if ">&" in cmd: explanation.append("2. Sends data/request through the established socket.")
        if "<&" in cmd or "cat 0<&" in cmd: explanation.append("3. Receives incoming data from the socket.")
        if "> /tmp/" in cmd or ">/tmp/" in cmd:
            match = re.search(r'>\s*(/tmp/[a-zA-Z0-9._-]+)', cmd)
            if match: explanation.append(f"4. Writes payload to: {match.group(1)}")
        if "chmod +x" in cmd: explanation.append("5. Sets executable permissions on downloaded file.")
        if " /tmp/" in cmd and "chmod" not in cmd: explanation.append("6. Executes the malicious binary.")
        return explanation

    def analyze_command(self):
        console.print("[info][*] Analyzing raw command string...[/info]")
        cmd = self.target
        clean_cmd = self.deobfuscate_text(cmd)
        
        if clean_cmd != cmd:
            console.print(f"[success][+] Deobfuscated command: {clean_cmd}[/success]")
            self.results["artifacts"].append({"type": "Heuristic Deobfuscation", "raw": cmd, "deobf": clean_cmd})
        
        logic = self.explain_command_logic(clean_cmd)
        if logic:
            console.print(Panel("\n".join(logic), title="Command Execution Timeline", border_style="cyan"))
            self.results["artifacts"].append({"type": "Execution Timeline", "steps": logic})

        if "/linux" in clean_cmd: self.results["vulnerabilities"].append("Dropper: Linux Payload Request Detected")
        
        self.results["network"]["ips"].update(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', clean_cmd))
        self.results["network"]["urls"].update(re.findall(r'https?://[^\s<>"]+', clean_cmd))
        
        blobs = re.findall(r'[a-zA-Z0-9+/=]{40,}', clean_cmd)
        for b in blobs:
            try:
                dec = base64.b64decode(b)
                hex_val = dec.hex()[:64]
                self.results["artifacts"].append({"type": "Base64 Blob", "raw": b[:40]+"...", "hex": hex_val})
                try:
                    decoded_text = dec.decode('utf-8')
                    if len(decoded_text) > 20:
                        self.results["artifacts"].append({"type": "Decoded Text", "content": decoded_text[:200]})
                except: pass
            except: pass

    def deep_data_extraction(self, strings):
        for s in strings:
            if "BEGIN" in s and "PRIVATE" in s:
                self.results["artifacts"].append({"type": "Potential Private Key", "content": s})
        all_text = " ".join(strings)
        if any(p in all_text for p in ["123456", "root", "admin"]):
            self.results["capabilities"].add("Hardcoded Credential Dictionary")

    def extract_mimic_profile(self, strings):
        profile = {"headers": {}, "mimic_data": []}
        for s in strings:
            if "X-Node-ID" in s: profile["headers"]["X-Node-ID"] = "deadbeefcafebabe"
            if "p2pinfect/" in s: profile["headers"]["User-Agent"] = s
        bot_conf = {"version": "1.0.0", "os": "linux", "arch": "x86_64"}
        profile["mimic_data"].append(bot_conf)
        profile_path = f"{self.target}.profile.json"
        with open(profile_path, 'w') as f: json.dump(profile, f, indent=2)
        return profile_path

    def analyze_file(self):
        if not os.path.isfile(self.target): return
        console.print(f"[info][*] Performing deep static analysis on: {self.target}[/info]")
        with open(self.target, 'rb') as f:
            data = f.read()
            self.results["metadata"]["sha256"] = hashlib.sha256(data).hexdigest()
            self.results["metadata"]["size"] = len(data)
            try:
                elffile = ELFFile(f)
                self.results["metadata"]["type"] = "ELF Binary"
                self.results["metadata"]["arch"] = elffile.get_machine_arch()
            except: self.results["metadata"]["type"] = "Non-ELF / Data"
        strings = subprocess.getoutput(f"strings {self.target}").splitlines()
        self.deep_data_extraction(strings)
        self.extract_mimic_profile(strings)
        cap_patterns = {"Network (C2)": r'socket|connect', "Cryptography": r'aes|rsa|sha', "Evasion": r'ptrace|vmware'}
        for s in strings:
            for cap, pat in cap_patterns.items():
                if re.search(pat, s, re.I): self.results["capabilities"].add(cap)
            if re.match(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', s): self.results["network"]["ips"].add(s)
            if re.match(r'https?://', s): self.results["network"]["urls"].add(s)

    def generate_report(self):
        tree = Tree("[bold cyan]Forensic Report[/bold cyan]")
        meta = tree.add("[bold magenta]Metadata[/bold magenta]")
        for k, v in self.results["metadata"].items(): meta.add(f"{k.upper()}: [green]{v}[/green]")
        net = tree.add("[bold red]Network Indicators[/bold red]")
        for ip in [i for i in self.results["network"]["ips"] if i not in ["127.0.0.1", "0.0.0.0"]]: net.add(f"IP: [danger]{ip}[/danger]")
        caps = tree.add("[bold yellow]Capabilities[/bold yellow]")
        for c in sorted(list(self.results["capabilities"])): caps.add(c)
        if self.results["artifacts"]:
            art = tree.add("[bold blue]Deobfuscated Artifacts[/bold blue]")
            for a in self.results["artifacts"]:
                if 'hex' in a: art.add(f"{a['type']}: [dim]{a['hex']}...[/dim]")
                elif 'deobf' in a: art.add(f"{a['type']}: [green]{a['deobf']}[/green]")
                elif 'steps' in a: art.add(f"Logic Steps: [green]{len(a['steps'])} identified[/green]")
        console.print(tree)

    def run(self):
        console.print(Panel.fit("🧪 [bold white]UNIVERSAL MALWARE ANALYST v2.2[/bold white]", border_style="magenta"))
        if self.is_file: self.analyze_file()
        else: self.analyze_command()
        self.generate_report()

if __name__ == "__main__":
    if len(sys.argv) < 2: sys.exit(1)
    UniversalMalwareAnalyst(sys.argv[1]).run()
