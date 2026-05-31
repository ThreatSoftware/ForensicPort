"""Elasticsearch client for T-Pot behind the HTTPS gateway."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional
from urllib.parse import urljoin

import requests

try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass

from .config import TPotConfig

PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]

COMMAND_FIELDS = (
    "cowrie.command.input",
    "input",
    "command",
    "message",
)
IP_FIELDS = ("src_ip", "source.ip", "client.ip")


def nested_get(data: dict, dotted: str) -> Any:
    cur: Any = data
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def coerce(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def field(src: dict, *names: str) -> str:
    for name in names:
        if "." in name:
            val = coerce(nested_get(src, name))
        else:
            val = coerce(src.get(name))
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def is_private_ip(ip: str) -> bool:
    if not ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETS)
    except ValueError:
        return False


class ESClient:
    def __init__(self, config: TPotConfig):
        self.config = config
        self.base_url = config.url.rstrip("/") + "/"
        self.session = requests.Session()
        self.session.verify = config.verify_tls
        if config.user:
            self.session.auth = (config.user, config.password)
        self.es_base: Optional[str] = None
        self.mode: Optional[str] = None

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = urljoin(self.es_base or self.base_url, path.lstrip("/"))
        kwargs.setdefault("timeout", self.config.timeout)
        return self.session.request(method, url, **kwargs)

    def connect(self) -> str:
        if self.es_base:
            return self.es_base
        for candidate in ("es", "elasticsearch", ""):
            base = urljoin(self.base_url, candidate.strip("/") + "/") if candidate else self.base_url
            try:
                resp = self.session.get(base, timeout=self.config.timeout)
            except requests.RequestException as exc:
                continue
            if resp.status_code == 401:
                raise RuntimeError("HTTP 401 — check TPOT_USER / TPOT_PASSWORD")
            try:
                body = resp.json()
            except ValueError:
                body = {}
            if resp.ok and ("cluster_name" in body or body.get("tagline") == "You Know, for Search"):
                self.es_base = base
                self.mode = "elasticsearch"
                return base
            cat = self.session.get(urljoin(base, "_cat/indices?format=json"), timeout=self.config.timeout)
            if cat.ok and "json" in cat.headers.get("content-type", ""):
                self.es_base = base
                self.mode = "elasticsearch"
                return base
        raise RuntimeError("Could not locate Elasticsearch endpoint behind T-Pot URL")

    def search(
        self,
        query: dict,
        size: int = 500,
        sort: Optional[list] = None,
        aggs: Optional[dict] = None,
        index: Optional[str] = None,
    ) -> dict:
        import requests

        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                self.connect()
                body: dict[str, Any] = {
                    "size": size,
                    "sort": sort or [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
                    "query": query,
                }
                if aggs:
                    body["size"] = 0
                    body["aggs"] = aggs
                    body["track_total_hits"] = True
                idx = index or self.config.index
                resp = self._request("POST", f"{idx}/_search", json=body)
                if resp.status_code == 401:
                    raise RuntimeError("HTTP 401 during search — check credentials")
                resp.raise_for_status()
                return resp.json()
            except (requests.ConnectionError, requests.exceptions.ChunkedEncodingError) as exc:
                last_exc = exc
                self.es_base = None
                self.session = requests.Session()
                self.session.verify = self.config.verify_tls
                if self.config.user:
                    self.session.auth = (self.config.user, self.config.password)
                if attempt == 0:
                    continue
                raise
        if last_exc:
            raise last_exc
        raise RuntimeError("Elasticsearch search failed")

    def time_filter(self, lookback: str) -> dict:
        return {"range": {"@timestamp": {"gte": f"now-{lookback}"}}}

    def external_filter(self) -> dict:
        return {
            "bool": {
                "must_not": [
                    {"prefix": {"src_ip": "192.168."}},
                    {"prefix": {"src_ip": "10."}},
                    {"prefix": {"src_ip": "172.16."}},
                    {"prefix": {"src_ip": "127."}},
                ]
            }
        }

    def base_filters(self, lookback: str, external: bool = False) -> list:
        filters = [self.time_filter(lookback)]
        if external or self.config.exclude_private_ips:
            filters.append(self.external_filter())
        return filters

    def extract_command(self, src: dict) -> str:
        for f in COMMAND_FIELDS:
            val = field(src, f) if f != "message" else ""
            if f == "message":
                raw = coerce(src.get("message"))
                if isinstance(raw, str):
                    m = re.search(r"(?:CMD|Command found|input)[=: ]+(.+)$", raw, re.I)
                    val = (m.group(1) if m else raw).strip()
            if val:
                return val
        return ""

    def extract_ip(self, src: dict) -> str:
        for f in IP_FIELDS:
            val = field(src, f)
            if val and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", val):
                return val
        return ""
