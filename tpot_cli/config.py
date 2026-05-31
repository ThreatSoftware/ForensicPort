"""Configuration from env vars and optional config file."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

CONFIG_DIR = Path(os.getenv("XDG_CONFIG_HOME", Path.home() / ".config")) / "tpot-cli"
CONFIG_FILE = CONFIG_DIR / "config.json"

DEFAULT_URL = "https://192.168.0.54:64297"
DEFAULT_INDEX = "logstash-*"
DEFAULT_SSH_HOST = "192.168.0.54"
DEFAULT_SSH_PORT = 22

# Common T-Pot honeypot artifact directories on the host
DATA_PATHS = {
    "cowrie_dl": "/data/cowrie/dl",
    "cowrie_tty": "/data/cowrie/tty",
    "dionaea": "/data/dionaea",
    "dionaea_binaries": "/data/dionaea/binaries",
    "dionaea_bistreams": "/data/dionaea/bistreams",
    "honeytrap": "/data/honeytrap/downloads",
    "adbhoney": "/data/adbhoney/downloads",
    "citrix": "/data/citrixhoneypot/logs",
    "mailoney": "/data/mailoney",
}


@dataclass
class TPotConfig:
    url: str = DEFAULT_URL
    user: str = "administrator"
    password: str = ""
    index: str = DEFAULT_INDEX
    verify_tls: bool = False
    timeout: int = 60
    ssh_host: str = DEFAULT_SSH_HOST
    ssh_port: int = DEFAULT_SSH_PORT
    ssh_user: str = "root"
    ssh_password: str = ""
    ssh_key: str = ""
    output_dir: str = "tpot_downloads"
    exclude_private_ips: bool = False

    @classmethod
    def load(cls) -> "TPotConfig":
        cfg = cls(
            url=os.getenv("TPOT_URL", DEFAULT_URL),
            user=os.getenv("TPOT_USER", "administrator"),
            password=os.getenv("TPOT_PASSWORD", ""),
            index=os.getenv("TPOT_INDEX", DEFAULT_INDEX),
            verify_tls=os.getenv("TPOT_VERIFY_TLS", "").lower() in ("1", "true", "yes"),
            ssh_host=os.getenv("TPOT_SSH_HOST", DEFAULT_SSH_HOST),
            ssh_port=int(os.getenv("TPOT_SSH_PORT", str(DEFAULT_SSH_PORT))),
            ssh_user=os.getenv("TPOT_SSH_USER", "root"),
            ssh_password=os.getenv("TPOT_SSH_PASSWORD", ""),
            ssh_key=os.getenv("TPOT_SSH_KEY", ""),
            output_dir=os.getenv("TPOT_OUTPUT_DIR", "tpot_downloads"),
            exclude_private_ips=os.getenv("TPOT_EXTERNAL_ONLY", "").lower() in ("1", "true", "yes"),
        )
        if CONFIG_FILE.is_file():
            try:
                data = json.loads(CONFIG_FILE.read_text())
                for key, val in data.items():
                    if hasattr(cfg, key) and val is not None:
                        setattr(cfg, key, val)
            except (json.JSONDecodeError, OSError):
                pass
        if not cfg.password and os.getenv("TPOT_PASSWORD"):
            cfg.password = os.getenv("TPOT_PASSWORD", "")
        return cfg

    def save(self) -> None:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        CONFIG_FILE.write_text(json.dumps(asdict(self), indent=2) + "\n")

    def masked(self) -> dict:
        d = asdict(self)
        for key in ("password", "ssh_password"):
            if d.get(key):
                d[key] = "****"
        return d
