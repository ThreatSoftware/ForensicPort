#!/usr/bin/env python3
"""Raw TCP protocol fuzzing against C2 listeners."""

import socket
import struct
import sys


def probe(host, port, payload):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect((host, port))
        frame = struct.pack(">I", len(payload)) + payload
        s.sendall(frame)
        resp = s.recv(4096)
        s.close()
        return resp
    except Exception as e:
        return str(e).encode()


def run_fuzz(host: str, port: int = 60127) -> None:
    handshakes = [
        b"\x01\x02\x03\x04",
        b'{"type":"ping"}',
        b'{"type":"register","node_id":"test"}',
        b"GET / HTTP/1.0\r\n\r\n",
        b"GET /linux",
        b"\x00" * 100,
    ]
    for h in handshakes:
        print(f"Probing {host}:{port} with: {h!r}")
        r = probe(host, port, h)
        print(f"Response ({len(r)} B): {r[:128].hex()}\n")


if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 60127
    run_fuzz(h, p)
