#!/usr/bin/env python3
"""
orchestrator.py — Professional Malware Forensic Conductor
Autonomous, recursive pipeline for command breakdown and dropper fetching.
"""

import os
import sys
import subprocess
import json
import re
import ipaddress
import hashlib
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.theme import Theme

FORENSICS_PKG = "tpot_cli.forensics"


def _tool_cmd(module: str, *args: str) -> list[str]:
    return [sys.executable, "-m", f"{FORENSICS_PKG}.{module}", *map(str, args)]

custom_theme = Theme({
    "info": "cyan",
    "warning": "yellow",
    "danger": "bold red",
    "success": "bold green",
    "header": "bold magenta",
})

console = Console(theme=custom_theme)

class MalwareOrchestrator:
    def __init__(self, target):
        self.target = target
        self.target_type = self.detect_target_type(target)
        self.target_id = self.generate_target_id(target)
        self.workspace = os.path.join("analysis_results", self.target_id)
        os.makedirs(self.workspace, exist_ok=True)
        
        self.batch_results = {} # target -> results dict
        self.files_generated = []

    def generate_target_id(self, target):
        clean = re.sub(r'[^a-zA-Z0-9]', '_', target)[:50]
        if len(target) > 50:
            clean += "_" + hashlib.md5(target.encode()).hexdigest()[:8]
        return clean

    def detect_target_type(self, target):
        if os.path.exists(target):
            if target.endswith('.json'): return "batch"
            return "file"
        try:
            ipaddress.ip_address(target)
            return "ip"
        except ValueError:
            if re.match(r'https?://', target): return "url"
            return "command"

    def log_important(self, msg):
        console.print(f"[danger] 🚨 {msg}[/danger]")

    def run_tool(self, cmd, label, target_workspace, timeout=120):
        console.print(f"[info] 🛠️  Running {label}...[/info]")
        full_output = []
        import time, threading, queue
        def reader(pipe, out_queue):
            try:
                for line in iter(pipe.readline, ''): out_queue.put(line)
            except: pass
            pipe.close()

        try:
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, universal_newlines=True)
            out_queue = queue.Queue()
            t = threading.Thread(target=reader, args=(process.stdout, out_queue)); t.daemon = True; t.start()
            start_time = time.time()
            while True:
                if time.time() - start_time > timeout:
                    process.terminate(); console.print(f"[warning] ⚠️  {label} timed out[/warning]")
                    full_output.append(f"\n[TIMEOUT]"); break
                try:
                    line = out_queue.get(timeout=0.1).strip()
                    if line:
                        if any(x in line.lower() for x in ["ip:", "url:", "password", "vulnerability", "hit!", "success", "bypass", "dropper"]):
                            console.print(f"  [danger] 🔥 {line}[/danger]")
                        else: console.print(f"  [dim] {line}[/dim]")
                        full_output.append(line)
                except queue.Empty:
                    if process.poll() is not None: break
            
            log_file = os.path.join(target_workspace, f"{label.lower().replace(' ', '_')}.log")
            with open(log_file, "w") as f: f.write("\n".join(full_output))
            return "\n".join(full_output)
        except Exception as e:
            return str(e)

    def analyze_single_target(self, target, ttype, parent_workspace):
        target_id = self.generate_target_id(target)
        target_workspace = os.path.join(parent_workspace, target_id)
        os.makedirs(target_workspace, exist_ok=True)
        
        results = {"static": {}, "c2": {}, "ips": set(), "urls": set(), "profile": None}
        console.rule(f"[header] 🎯 Target: {target[:60]}...[/header]")

        if ttype == "file":
            out = self.run_tool(_tool_cmd("malware_forensics", target), "Forensics", target_workspace)
            results["static"]["forensics"] = out
            # Recursive check for unpacked
            unpacked = f"{target}.unpacked"
            if os.path.exists(unpacked):
                new_unpacked = os.path.join(target_workspace, os.path.basename(unpacked))
                os.rename(unpacked, new_unpacked); self.files_generated.append(new_unpacked)
                self.analyze_single_target(new_unpacked, "file", target_workspace)

            # Profile
            profile_path = f"{target}.profile.json"
            if os.path.exists(profile_path): results["profile"] = profile_path

        elif ttype == "command":
            out = self.run_tool(_tool_cmd("universal_analyst", target), "Analyst", target_workspace)
            results["static"]["analyst"] = out
            clean_out = self.strip_ansi(out)
            results["ips"].update(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', clean_out))
            
            # Dropper Awareness
            if "Dropper:" in clean_out:
                self.log_important("Dropper behavior detected in command!")
                for ip in list(results["ips"]):
                    if ip not in ["127.0.0.1", "0.0.0.0"]:
                        platform = "linux" if "Linux" in clean_out else "windows"
                        console.print(f"[info] 🚀 Auto-fetching {platform} payload from {ip}...[/info]")
                        self.run_tool(_tool_cmd("p2pinfect_ctl", ip), f"Fetcher_{platform}", target_workspace)

        for ip in list(results["ips"]):
            if ip not in ["127.0.0.1", "0.0.0.0"]:
                console.print(f"[info] 🌐 Pivoting to C2 Analysis: {ip}[/info]")
                
                attacker_cmd = _tool_cmd("c2_attacker", ip, "60127")
                if results["profile"]:
                    attacker_cmd.append(results["profile"])

                results["c2"][ip] = {
                    "hunter": self.run_tool(_tool_cmd("c2_hunter", ip), "Hunter", target_workspace),
                    "attacker": self.run_tool(attacker_cmd, "Attacker", target_workspace),
                    "ctl": self.run_tool(_tool_cmd("p2pinfect_ctl", ip), "Controller", target_workspace),
                }
                # New Capture check
                for f in os.listdir('.'):
                    if f.startswith('captured_') and f.endswith('.bin'):
                        self.log_important(f"NEW STAGE DISCOVERED: {f}")
                        new_f = os.path.join(target_workspace, f); os.rename(f, new_f)
                        self.files_generated.append(new_f)
                        self.analyze_single_target(new_f, "file", target_workspace)
        
        self.batch_results[target] = results
        return results

    def generate_report(self):
        console.rule("[header] 📝 Generating Master Report[/header]")
        report_path = os.path.join(self.workspace, "master_report.md")
        report_md = f"# Master Forensic Report\nGenerated: {datetime.now()}\nTarget: `{self.target}`\n\n"
        
        for target, res in self.batch_results.items():
            report_md += f"## 🎯 Target: `{target[:100]}`\n"
            if res["static"]:
                report_md += "### Static Analysis\n"
                for tool, out in res["static"].items():
                    report_md += f"#### {tool}\n```text\n{self.strip_ansi(out)}\n```\n"
            if res["c2"]:
                report_md += "### C2 / Network Analysis\n"
                for ip, tools in res["c2"].items():
                    report_md += f"#### Host: {ip}\n"
                    for t, out in tools.items():
                        report_md += f"##### {t}\n```text\n{self.strip_ansi(out)}\n```\n"
            report_md += "---\n\n"

        with open(report_path, "w") as f: f.write(report_md)
        console.print(f"[success] ✅ Master Report Saved: {report_path}[/success]")

    def strip_ansi(self, text):
        return re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])').sub('', text)

    def run(self):
        if self.target_type == "batch":
            with open(self.target, 'r') as f: data = json.load(f)
            commands = data.get("commands", [])
            ips = data.get("ips", [])
            
            unique_commands = list(set(commands))
            unique_ips = list(set(ips))
            
            console.print(f"[info] 🔢 Analyzing {len(unique_commands)} commands and {len(unique_ips)} source IPs.[/info]")
            
            # Analyze Source IPs
            for i, ip in enumerate(unique_ips):
                console.print(f"\n[header] 🌐 Source IP Progress: {i+1}/{len(unique_ips)}[/header]")
                self.analyze_single_target(ip, "ip", self.workspace)

            # Analyze Commands
            for i, cmd in enumerate(unique_commands):
                console.print(f"\n[header] ⏩ Command Progress: {i+1}/{len(unique_commands)}[/header]")
                clean = cmd
                if "input" in cmd:
                    m = re.search(r'input(.*)$', cmd)
                    if m: clean = m.group(1).strip()
                self.analyze_single_target(clean, "command", self.workspace)
        else:
            self.analyze_single_target(self.target, self.target_type, self.workspace)
        self.generate_report()

if __name__ == "__main__":
    if len(sys.argv) < 2: sys.exit(1)
    orchestrator = MalwareOrchestrator(sys.argv[1])
    orchestrator.run()
