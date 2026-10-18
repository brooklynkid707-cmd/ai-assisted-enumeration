"""Normalization helpers applied after collection and before triage.

Collectors already emit the common :class:`Finding` schema; this module
handles the cross-collector concerns:

* **de-duplication** - the same observation seen by two collectors (e.g.
  Nmap and the live scanner both reporting tcp/22) is collapsed to one;
* **asset resolution** - DNS ``A`` records let us treat ``dev.example.com``
  and ``203.0.113.22`` as the same asset, so an HTTP finding on the hostname
  and an Nmap finding on the IP can be chained into one attack path.
"""

from __future__ import annotations

import json
from pathlib import Path

from aienum.models import Finding


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop findings with identical identity (asset/port/category/title/evidence)."""
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if f.id in seen:
            continue
        seen.add(f.id)
        out.append(f)
    return out


class AssetResolver:
    """Map hostnames to IPs (and back) using DNS A/AAAA records."""

    def __init__(self) -> None:
        self.host_to_ip: dict[str, str] = {}
        self.ip_to_hosts: dict[str, list[str]] = {}

    @classmethod
    def from_dns_json(cls, path: str | Path | None) -> "AssetResolver":
        """Build a resolver from the same JSON the DNS collector consumes."""
        resolver = cls()
        if not path:
            return resolver
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        for rec in data.get("records", []) or []:
            if str(rec.get("type", "")).upper() in {"A", "AAAA"}:
                resolver.add(str(rec.get("name", "")), str(rec.get("value", "")))
        return resolver

    def add(self, hostname: str, ip: str) -> None:
        """Register one hostname -> ip mapping."""
        hostname = hostname.lower().rstrip(".")
        if not hostname or not ip:
            return
        self.host_to_ip.setdefault(hostname, ip)
        hosts = self.ip_to_hosts.setdefault(ip, [])
        if hostname not in hosts:
            hosts.append(hostname)

    def canonical(self, asset: str) -> str:
        """Return the IP for a known hostname, otherwise the asset unchanged."""
        return self.host_to_ip.get(asset.lower(), asset)

    def label(self, asset: str) -> str:
        """Human label such as ``203.0.113.22 (dev.example.com)``."""
        canon = self.canonical(asset)
        hosts = self.ip_to_hosts.get(canon, [])
        if hosts and canon != asset:
            return f"{canon} ({asset})"
        if hosts:
            return f"{canon} ({', '.join(hosts[:2])})"
        return asset
