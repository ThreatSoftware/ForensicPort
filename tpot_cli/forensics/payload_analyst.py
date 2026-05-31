#!/usr/bin/env python3
"""
payload_analyst.py — Deep static analysis of honeypot-captured binaries.
Extends the original universal_analyst.py with deobfuscation, IP decoding,
crypto key extraction, and structured IOC output.
"""

import os, sys, re, subprocess, hashlib, json, struct, base64, binascii
from pathlib import Path
from datetime import datetime

try:
    import requests
    requests.packages.urllib3.disable_warnings()
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ─── Colors ───────────────────────────────────────────────────────────────────
class C:
    RED  = '\033[91m'; GRN = '\033[92m'; YEL = '\033[93m'
    BLU  = '\033[94m'; MAG = '\033[95m'; CYN = '\033[96m'
    BOLD = '\033[1m';  END = '\033[0m'

def h(label, val, color=C.CYN):
    print(f"  {C.BOLD}{label:18s}{C.END}: {color}{val}{C.END}")


# ─── IP Deobfuscation ─────────────────────────────────────────────────────────

def decode_ip_variants(raw):
    """Try multiple IP obfuscation schemes and return all valid decodings."""
    results = []

    # Standard dotted decimal — but validate range
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', raw):
        parts = list(map(int, raw.split('.')))
        if all(0 <= p <= 255 for p in parts):
            results.append(("dotted-decimal", raw))

    # Octal octets (leading zero = octal in C/bash)
    if re.match(r'^0\d+\.0\d+\.0\d+\.0\d+$', raw) or re.match(r'^0\d', raw):
        try:
            parts = [int(x, 8) for x in raw.split('.')]
            if all(0 <= p <= 255 for p in parts):
                results.append(("octal", '.'.join(map(str, parts))))
        except:
            pass

    # Hex (0xC0A80001 style)
    if re.match(r'^0x[0-9a-fA-F]{8}$', raw):
        val = int(raw, 16)
        ip = '.'.join(str((val >> (8*i)) & 0xff) for i in reversed(range(4)))
        results.append(("hex-32bit", ip))

    # Integer (decimal 32-bit)
    if re.match(r'^\d{8,10}$', raw):
        val = int(raw)
        if val <= 0xFFFFFFFF:
            ip = '.'.join(str((val >> (8*i)) & 0xff) for i in reversed(range(4)))
            results.append(("decimal-32bit", ip))

    # Mixed: some octets look like octal
    parts_raw = raw.split('.')
    if len(parts_raw) == 4:
        try:
            decoded = []
            changed = False
            for p in parts_raw:
                if p.startswith('0') and len(p) > 1:
                    decoded.append(int(p, 8))
                    changed = True
                else:
                    decoded.append(int(p))
            if changed and all(0 <= x <= 255 for x in decoded):
                results.append(("mixed-octal", '.'.join(map(str, decoded))))
        except:
            pass

    return results


def extract_and_decode_ips(strings_list):
    """Find all IP-like strings and decode obfuscated variants."""
    ip_pattern = re.compile(r'\b0?[xX]?[\da-fA-F]{1,3}(?:\.0?[\da-fA-F]{1,3}){3}\b')
    found = {}
    for s in strings_list:
        for m in ip_pattern.finditer(s):
            raw = m.group()
            decoded = decode_ip_variants(raw)
            if decoded:
                found[raw] = decoded
    return found


# ─── Crypto / Key Extraction ──────────────────────────────────────────────────

def extract_crypto_material(raw_bytes):
    """Look for embedded keys, certs, seeds."""
    results = []

    # PEM blocks
    pems = re.findall(b'-----BEGIN [A-Z ]+-----[^-]+-----END [A-Z ]+-----', raw_bytes)
    for pem in pems:
        results.append(("PEM block", pem[:100].decode(errors='replace')))

    # 32-byte sequences (Ed25519 keys, ChaCha20 keys, etc.)
    # Look for high-entropy 32-byte runs (not null, not 0xff)
    for i in range(0, len(raw_bytes) - 32, 4):
        chunk = raw_bytes[i:i+32]
        entropy = len(set(chunk))
        if entropy > 20 and chunk != b'\x00'*32:
            # Check neighbourhood for labels
            ctx = raw_bytes[max(0,i-40):i+72]
            if any(kw in ctx for kw in [b'key', b'seed', b'priv', b'pub', b'secret', b'KEY']):
                results.append(("possible-key-32B", chunk.hex()))

    # UUID-like strings (might be tokens)
    uuids = re.findall(rb'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', raw_bytes, re.I)
    for u in uuids:
        results.append(("UUID/token", u.decode()))

    return results[:20]  # cap output


# ─── String Pattern Extractor ─────────────────────────────────────────────────

def extract_structured_strings(path):
    raw = subprocess.getoutput(f"strings -n 6 '{path}'").splitlines()
    # Also try 16-bit strings
    raw += subprocess.getoutput(f"strings -n 6 -e l '{path}'").splitlines()
    return list(set(raw))


def classify_strings(strings_list):
    out = {
        "c2_ips": [], "c2_urls": [], "c2_ports": [],
        "credentials": [], "paths": [], "commands": [],
        "crypto_hints": [], "source_files": [], "config_keys": [],
        "interesting": [],
    }

    for s in strings_list:
        s = s.strip()
        if not s or len(s) < 4:
            continue

        # URLs
        if re.match(r'https?://', s):
            out["c2_urls"].append(s)

        # IPs
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}(:\d+)?$', s):
            out["c2_ips"].append(s)

        # Ports referenced by number alone
        if re.match(r'^6\d{4}$', s):
            out["c2_ports"].append(s)

        # Rust/Go source files
        if re.search(r'\.(rs|go|c|cpp|py)$', s) and '/' in s:
            out["source_files"].append(s)

        # Shell commands / paths
        if s.startswith('/') and len(s) > 3:
            out["paths"].append(s)

        # Config/control keys (all-lowercase with underscores, typical Rust struct fields)
        if re.match(r'^[a-z][a-z0-9_]{3,40}$', s) and '_' in s:
            out["config_keys"].append(s)

        # Credentials / passwords (8-32 printable, mixed case or special chars)
        if re.match(r'^[\x21-\x7e]{8,32}$', s) and not s.startswith('/'):
            if re.search(r'[A-Z]', s) and re.search(r'[a-z]', s) and re.search(r'[\d!@#$%^&*]', s):
                out["credentials"].append(s)

        # Crypto
        if re.search(r'aes|chacha|curve25519|ed25519|rsa|sha|hmac|pkcs', s, re.I):
            out["crypto_hints"].append(s)

    return out


# ─── C2 Live Probe ────────────────────────────────────────────────────────────

def probe_c2_from_iocs(ips, urls):
    if not HAS_REQUESTS:
        print("  [!] requests not installed — skipping live probe")
        return
    targets = set()
    for ip in ips:
        # try common C2 ports
        for port in [60127, 60105, 8080, 80, 443, 4444, 1337]:
            targets.add(f"http://{ip}:{port}")
    for url in urls:
        targets.add(url.rstrip('/'))

    for base in targets:
        try:
            r = requests.get(base + "/", timeout=4, verify=False)
            print(f"  {C.GRN}[LIVE] {base}/ → {r.status_code} ({len(r.content)}B){C.END}")
            print(f"    Server: {r.headers.get('Server','?')}  Body: {r.text[:100]!r}")
        except:
            pass


# ─── UPX Unpack ───────────────────────────────────────────────────────────────

def try_unpack(path):
    out_path = path + ".unpacked"
    result = subprocess.getoutput(f"upx -d -o '{out_path}' '{path}' 2>&1")
    if os.path.exists(out_path):
        print(f"  {C.GRN}[+] UPX unpacked → {out_path}{C.END}")
        return out_path
    print(f"  [—] UPX unpack failed or not UPX: {result[:80]}")
    return None


# ─── Main Analysis ────────────────────────────────────────────────────────────

def analyze(path):
    print(f"\n{C.RED}{C.BOLD}╔══════════════════════════════════════════╗")
    print(f"║         PAYLOAD ANALYST — DEEP SCAN      ║")
    print(f"╚══════════════════════════════════════════╝{C.END}")

    path = os.path.abspath(path)
    if not os.path.exists(path):
        print(f"  {C.RED}File not found: {path}{C.END}")
        sys.exit(1)

    with open(path, 'rb') as f:
        raw = f.read()

    print(f"\n{C.BLU}{C.BOLD}[1] BINARY METADATA{C.END}")
    h("Path",    path)
    h("Size",    f"{len(raw):,} bytes")
    h("SHA256",  hashlib.sha256(raw).hexdigest(), C.YEL)
    h("MD5",     hashlib.md5(raw).hexdigest())
    ftype = subprocess.getoutput(f"file '{path}'").split(': ', 1)[-1]
    h("Type",    ftype)

    # UPX check
    if b'UPX!' in raw[:512] or b'UPX0' in raw:
        print(f"\n{C.BLU}{C.BOLD}[2] UPX DETECTED — Attempting unpack{C.END}")
        unpacked = try_unpack(path)
        if unpacked:
            path = unpacked
            with open(path, 'rb') as f:
                raw = f.read()
            h("Unpacked SHA256", hashlib.sha256(raw).hexdigest(), C.GRN)

    print(f"\n{C.BLU}{C.BOLD}[3] STRING EXTRACTION & CLASSIFICATION{C.END}")
    strings = extract_structured_strings(path)
    classified = classify_strings(strings)

    for cat, items in classified.items():
        if items:
            print(f"\n  {C.BOLD}{cat.upper()}{C.END} ({len(items)}):")
            for item in items[:30]:
                print(f"    {C.CYN}{item}{C.END}")
            if len(items) > 30:
                print(f"    ... and {len(items)-30} more")

    print(f"\n{C.BLU}{C.BOLD}[4] IP DEOBFUSCATION{C.END}")
    ip_map = extract_and_decode_ips(strings)
    for raw_ip, decodings in ip_map.items():
        for scheme, decoded in decodings:
            color = C.RED if scheme != "dotted-decimal" else C.YEL
            print(f"  {color}[{scheme}] {raw_ip!r:20s} → {decoded}{C.END}")

    print(f"\n{C.BLU}{C.BOLD}[5] CRYPTO MATERIAL SCAN{C.END}")
    crypto = extract_crypto_material(raw)
    if crypto:
        for kind, val in crypto:
            print(f"  {C.MAG}[{kind}] {val[:80]}{C.END}")
    else:
        print(f"  No obvious embedded keys found.")

    print(f"\n{C.BLU}{C.BOLD}[6] LIVE C2 PROBE{C.END}")
    probe_c2_from_iocs(classified["c2_ips"], classified["c2_urls"])

    print(f"\n{C.BLU}{C.BOLD}[7] IOC SUMMARY (JSON){C.END}")
    ioc = {
        "file": path,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "timestamp": datetime.now().isoformat(),
        "c2_ips": list(set(classified["c2_ips"])),
        "c2_urls": list(set(classified["c2_urls"])),
        "credentials": list(set(classified["credentials"]))[:40],
        "config_keys": list(set(classified["config_keys"]))[:40],
        "source_files": list(set(classified["source_files"]))[:20],
        "obfuscated_ips": {k: v for k, v in ip_map.items()},
    }
    print(json.dumps(ioc, indent=2, default=list))

    ioc_path = path + ".ioc.json"
    with open(ioc_path, 'w') as f:
        json.dump(ioc, f, indent=2, default=list)
    print(f"\n  {C.GRN}IOC file saved → {ioc_path}{C.END}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <binary_path>")
        sys.exit(1)
    analyze(sys.argv[1])
