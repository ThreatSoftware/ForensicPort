"""SSH/SFTP access to T-Pot host filesystem for artifact pull."""

from __future__ import annotations

import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from .config import TPotConfig, DATA_PATHS

try:
    import paramiko
except ImportError:
    paramiko = None


@dataclass
class RemoteFile:
    path: str
    name: str
    size: int
    mtime: float
    category: str = ""

    @property
    def size_human(self) -> str:
        n = self.size
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024:
                return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
            n /= 1024
        return f"{n:.1f}TB"


class SSHClient:
    def __init__(self, config: TPotConfig):
        self.config = config
        self._client: Optional["paramiko.SSHClient"] = None
        self._sftp: Optional["paramiko.SFTPClient"] = None

    @property
    def configured(self) -> bool:
        return bool(self.config.ssh_password or self.config.ssh_key)

    def connect(self) -> None:
        if paramiko is None:
            raise RuntimeError("paramiko is required for SSH: pip install paramiko")
        if self._client is not None:
            return
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = {
            "hostname": self.config.ssh_host,
            "port": self.config.ssh_port,
            "username": self.config.ssh_user,
            "timeout": self.config.timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if self.config.ssh_key and Path(self.config.ssh_key).expanduser().is_file():
            kwargs["key_filename"] = str(Path(self.config.ssh_key).expanduser())
        elif self.config.ssh_password:
            kwargs["password"] = self.config.ssh_password
        else:
            raise RuntimeError(
                "SSH not configured. Set TPOT_SSH_PASSWORD or TPOT_SSH_KEY, "
                f"or run: tpot config set --ssh-password '...'"
            )
        client.connect(**kwargs)
        self._client = client
        self._sftp = client.open_sftp()

    def close(self) -> None:
        if self._sftp:
            self._sftp.close()
            self._sftp = None
        if self._client:
            self._client.close()
            self._client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()

    def run(self, command: str) -> tuple[int, str, str]:
        self.connect()
        assert self._client
        _in, stdout, stderr = self._client.exec_command(command, timeout=self.config.timeout)
        code = stdout.channel.recv_exit_status()
        return code, stdout.read().decode(errors="replace"), stderr.read().decode(errors="replace")

    def list_dir(self, remote_path: str) -> list[RemoteFile]:
        self.connect()
        assert self._sftp
        files: list[RemoteFile] = []
        try:
            for entry in self._sftp.listdir_attr(remote_path):
                if stat.S_ISDIR(entry.st_mode):
                    continue
                files.append(
                    RemoteFile(
                        path=f"{remote_path.rstrip('/')}/{entry.filename}",
                        name=entry.filename,
                        size=entry.st_size,
                        mtime=entry.st_mtime,
                    )
                )
        except FileNotFoundError:
            return []
        return sorted(files, key=lambda f: f.mtime, reverse=True)

    def iter_data_dirs(self, categories: Optional[list[str]] = None) -> Iterator[tuple[str, list[RemoteFile]]]:
        cats = categories or list(DATA_PATHS.keys())
        for cat in cats:
            path = DATA_PATHS.get(cat)
            if not path:
                continue
            code, out, _ = self.run(f"test -d {path} && echo ok")
            if "ok" not in out:
                continue
            batch = self.list_dir(path)
            for rf in batch:
                rf.category = cat
            if batch:
                yield cat, batch

    def download(self, remote_path: str, local_path: Path, progress=None) -> Path:
        self.connect()
        assert self._sftp
        local_path.parent.mkdir(parents=True, exist_ok=True)
        if progress:
            st = self._sftp.stat(remote_path)
            progress.start(remote_path, st.st_size)
            def _cb(done, total):
                progress.update(done, total)
            self._sftp.get(remote_path, str(local_path), callback=_cb)
            progress.finish()
        else:
            self._sftp.get(remote_path, str(local_path))
        return local_path

    def find_by_hash(self, digest: str) -> list[str]:
        """Search common data dirs for a filename containing the hash."""
        digest = digest.lower().strip()
        patterns = " ".join(DATA_PATHS.values())
        cmd = (
            f"find {' '.join(set(DATA_PATHS.values()))} "
            f"-type f \\( -name '*{digest}*' -o -name '{digest}' \\) 2>/dev/null | head -20"
        )
        code, out, _ = self.run(cmd)
        return [line.strip() for line in out.splitlines() if line.strip()]


class SCPFallback:
    """Fallback pull via scp when paramiko unavailable or preferred."""

    @staticmethod
    def pull(config: TPotConfig, remote: str, local: Path) -> bool:
        local.parent.mkdir(parents=True, exist_ok=True)
        target = f"{config.ssh_user}@{config.ssh_host}:{remote}"
        cmd = ["scp", "-P", str(config.ssh_port), "-o", "StrictHostKeyChecking=no"]
        if config.ssh_key:
            cmd.extend(["-i", str(Path(config.ssh_key).expanduser())])
        cmd.extend([target, str(local)])
        env = os.environ.copy()
        if config.ssh_password and not config.ssh_key:
            # sshpass if available
            if subprocess.run(["which", "sshpass"], capture_output=True).returncode == 0:
                cmd = ["sshpass", "-p", config.ssh_password] + cmd
            else:
                return False
        return subprocess.run(cmd, env=env).returncode == 0
