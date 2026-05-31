"""Config init/show/set."""

from __future__ import annotations

import getpass
import json

from .config import CONFIG_FILE, TPotConfig
from . import ui


def cmd_config(args, config: TPotConfig) -> int:
    if args.action == "show":
        ui.banner("Configuration", str(CONFIG_FILE))
        ui.console.print_json(json.dumps(config.masked()))
        ui.info(f"Config file: {CONFIG_FILE} ({'exists' if CONFIG_FILE.is_file() else 'not created'})")
        return 0

    if args.action == "init":
        ui.banner("Initialize Config", "Values saved to ~/.config/tpot-cli/config.json")
        config.url = ui.console.input(f"TPot URL [{config.url}]: ") or config.url
        config.user = ui.console.input(f"Username [{config.user}]: ") or config.user
        config.password = getpass.getpass("HTTPS password (Elasticsearch/Kibana): ") or config.password
        config.ssh_host = ui.console.input(f"SSH host [{config.ssh_host}]: ") or config.ssh_host
        config.ssh_user = ui.console.input(f"SSH user [{config.ssh_user}]: ") or config.ssh_user
        config.ssh_password = getpass.getpass("SSH password (for file pull, often root/tsec): ") or config.ssh_password
        config.save()
        ui.success(f"Saved {CONFIG_FILE}")
        return 0

    if args.action == "set":
        if args.url:
            config.url = args.url
        if args.user:
            config.user = args.user
        if args.password:
            config.password = args.password
        if args.ssh_host:
            config.ssh_host = args.ssh_host
        if args.ssh_user:
            config.ssh_user = args.ssh_user
        if args.ssh_password:
            config.ssh_password = args.ssh_password
        if args.output_dir:
            config.output_dir = args.output_dir
        config.save()
        ui.success("Configuration updated")
        return 0

    return 1
