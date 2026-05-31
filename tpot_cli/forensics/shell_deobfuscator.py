#!/usr/bin/env python3
"""Deep shell command deobfuscator — char mapping, encodings, and normalization."""

from __future__ import annotations

import base64
import codecs
import re


def _try_rot13(text: str) -> tuple[str, bool]:
    if "tr " not in text or "n-za-m" not in text:
        return text, False
    try:
        return codecs.encode(text, "rot_13"), True
    except Exception:
        return text, False


def deobfuscate(cmd: str) -> tuple[str, list[str]]:
    """Return cleaned command and list of transformation steps applied."""
    current = cmd
    steps: list[str] = []
    max_passes = 12

    for _ in range(max_passes):
        changed = False
        prev = current

        # ${IFS} / $IFS → space
        new = re.sub(r"\$\{?IFS\}?", " ", current)
        if new != current:
            current = new
            steps.append("Expanded ${IFS}")
            changed = True

        # $'...' bash C-strings
        def _expand_dollar_quote(m: re.Match) -> str:
            raw = m.group(1)
            out = []
            i = 0
            while i < len(raw):
                if raw[i : i + 2] == "\\x" and i + 3 < len(raw):
                    out.append(chr(int(raw[i + 2 : i + 4], 16)))
                    i += 4
                elif raw[i : i + 2] in ("\\n", "\\t", "\\r"):
                    out.append({"\\n": "\n", "\\t": "\t", "\\r": "\r"}[raw[i : i + 2]])
                    i += 2
                else:
                    out.append(raw[i])
                    i += 1
            return "".join(out)

        new = re.sub(r"\$'((?:\\.|[^'])*)'", lambda m: _expand_dollar_quote(m), current)
        if new != current:
            current = new
            steps.append("Expanded $'…' strings")
            changed = True

        # String joining: 'a'+'b' → ab
        new = re.sub(r"(['\"])\s*\+\s*\1", "", current)
        if new != current:
            current = new
            steps.append("Merged quoted strings")
            changed = True

        # Hex escapes \x41
        new = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), current)
        if new != current:
            current = new
            steps.append("Decoded \\x hex escapes")
            changed = True

        # Octal escapes \101
        new = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), current)
        if new != current:
            current = new
            steps.append("Decoded octal escapes")
            changed = True

        # Base64 blobs (40+ chars)
        for blob in re.findall(r"[a-zA-Z0-9+/=]{40,}", current):
            try:
                dec = base64.b64decode(blob, validate=False)
                if dec and all(32 <= c <= 126 for c in dec):
                    decoded_str = dec.decode("utf-8")
                    current = current.replace(blob, f"{{B64: {decoded_str}}}")
                    steps.append(f"Decoded base64 → {decoded_str[:40]}…")
                    changed = True
            except Exception:
                pass

        rot, did = _try_rot13(current)
        if did and rot != current:
            current = rot
            steps.append("Applied ROT13 (tr n-za-m)")
            changed = True

        # Collapse whitespace
        new = re.sub(r"\s+", " ", current).strip()
        if new != current:
            current = new
            if "Collapsed whitespace" not in steps:
                steps.append("Collapsed whitespace")
            changed = True

        if not changed or current == prev:
            break

    # Semantic annotations (always useful even if text unchanged)
    if re.search(r"\|\s*(?:ba)?sh\b", current):
        steps.append("Pipe executor: shell (|sh)")
    if re.search(r"base64\s*-d", current, re.I):
        steps.append("Pipeline includes base64 decode")
    if re.search(r"/dev/tcp/", current):
        steps.append("Reverse shell via /dev/tcp")
    if re.search(r"(?:wget|curl)\s", current, re.I):
        steps.append("Remote fetch (wget/curl)")

    return current, steps


def extract_decoded_strings(text: str) -> list[dict]:
    """Pull decodable blobs and inline {B64: …} markers from text."""
    found: list[dict] = []

    for blob in re.findall(r"[a-zA-Z0-9+/=]{40,}", text):
        try:
            raw = base64.b64decode(blob, validate=False)
            entry = {"type": "base64", "raw": blob[:48] + ("…" if len(blob) > 48 else ""), "size": len(raw)}
            try:
                entry["text"] = raw.decode("utf-8")[:500]
            except UnicodeDecodeError:
                entry["hex"] = raw[:64].hex()
                if raw[:4] in (b"\x7fELF", b"MZ\x90"):
                    entry["type"] = "base64_binary"
            found.append(entry)
        except Exception:
            pass

    for m in re.finditer(r"\{B64:\s*(.+?)\}", text):
        found.append({"type": "inline_b64", "text": m.group(1)})

    for m in re.finditer(r"\\x([0-9a-fA-F]{2})", text):
        found.append({"type": "hex_escape", "char": chr(int(m.group(1), 16)), "raw": m.group(0)})

    return found


def explain_command(cmd: str) -> list[str]:
    """Human-readable execution timeline."""
    steps: list[str] = []
    if re.search(r"(?:wget|curl)\s", cmd, re.I):
        urls = re.findall(r"https?://[^\s|;&'\"]+", cmd)
        for url in urls:
            steps.append(f"Downloads remote content from {url}")
        if re.search(r"\|\s*(?:ba)?sh", cmd):
            steps.append("Pipes downloaded content directly into a shell for execution")
        elif re.search(r"-o\s?\S+", cmd):
            m = re.search(r"-o\s?(\S+)", cmd)
            if m:
                steps.append(f"Writes payload to {m.group(1)}")
    if re.search(r"chmod\s+\+x", cmd):
        steps.append("Marks dropped file as executable")
    if re.search(r"nohup", cmd, re.I):
        steps.append("Detaches process with nohup (persistence)")
    if "/dev/tcp/" in cmd:
        m = re.search(r"/dev/tcp/([\d.]+)/(\d+)", cmd)
        if m:
            steps.append(f"Opens reverse shell to {m.group(1)}:{m.group(2)}")
    if re.search(r"python\s+-c|perl\s+-e|ruby\s+-e", cmd, re.I):
        steps.append("Inline interpreter execution (staged script)")
    if "/linux" in cmd or "/windows" in cmd:
        steps.append("Platform-specific C2 payload path detected (P2Pinfect-style)")
    if not steps:
        steps.append("No multi-step dropper pattern identified — static IOC extraction only")
    return steps
