"""C2 hunting, fetching, and probing."""

from __future__ import annotations

import asyncio
import sys

from .config import TPotConfig
from . import ui


def _run_async(coro):
    return asyncio.run(coro)


def cmd_c2_hunt(args, config: TPotConfig) -> int:
    from .forensics.c2_hunter import C2Hunter

    ui.banner("C2 Hunter", f"{args.host}:{args.port}")

    async def _go():
        hunter = C2Hunter(args.host, args.port)
        try:
            await hunter.run_all()
        finally:
            await hunter.close()

    _run_async(_go())
    return 0


def cmd_c2_fetch(args, config: TPotConfig) -> int:
    from .forensics.p2pinfect_ctl import P2PInfectInteracter

    ui.banner("C2 Fetch", f"{args.host}:{args.port}")

    async def _go():
        ctl = P2PInfectInteracter(args.host, args.port)
        if await ctl.check_status():
            await ctl.discover_ip()
            if args.platform:
                await ctl.download_payload(args.platform)
            else:
                await ctl.download_payload("linux")
                await ctl.download_payload("windows")
            await ctl.simulate_p2p_handshake()
        await ctl.client.aclose()

    _run_async(_go())
    return 0


def cmd_c2_attack(args, config: TPotConfig) -> int:
    from .forensics.c2_attacker import C2Attacker

    ui.banner("C2 Attacker", f"{args.host}:{args.port}")

    async def _go():
        atk = C2Attacker(args.host, args.port, args.profile)
        try:
            await atk.run_all()
        finally:
            await atk.close()

    _run_async(_go())
    return 0


def cmd_c2_fuzz(args, config: TPotConfig) -> int:
    from .forensics.proto_fuzzer import run_fuzz

    ui.banner("Protocol Fuzzer", f"{args.host}:{args.port}")
    run_fuzz(args.host, args.port)
    return 0
