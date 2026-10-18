"""Nmap XML (``-oX``) collector.

Parses ``<host>`` / ``<port>`` elements and emits one finding per open port.
Service fingerprints (``<service product= version=>``) are preserved so the
triage engine can match them against the version knowledge base. Script output
(``<script id="http-title">``) is captured as extra evidence when present.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterator

from aienum.collectors.base import BaseCollector
from aienum.collectors.services import classify
from aienum.models import Category, Finding

ADMIN_TITLE_HINTS = ("admin", "login", "dashboard", "manager", "console", "phpmyadmin", "jenkins")


class NmapCollector(BaseCollector):
    """Parse Nmap XML output into findings."""

    name = "nmap"

    def _collect(self, path: Path) -> Iterator[Finding]:
        # defusedxml is not in the allowed dependency list; stdlib ElementTree in
        # Python 3.11+ already refuses entity expansion attacks (billion laughs)
        # and does not resolve external entities, which is what matters here.
        tree = ET.parse(path)
        root = tree.getroot()
        if root.tag != "nmaprun":
            raise ValueError(f"{path} does not look like Nmap XML (root tag is <{root.tag}>)")

        for host in root.iter("host"):
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue
            asset = self._asset_name(host)
            if not asset:
                continue
            for port in host.iter("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                yield from self._port_findings(asset, port)

    @staticmethod
    def _asset_name(host: ET.Element) -> str | None:
        """Prefer the IPv4 address; fall back to the first hostname."""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                return addr.get("addr")
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv6":
                return addr.get("addr")
        hn = host.find("hostnames/hostname")
        return hn.get("name") if hn is not None else None

    def _port_findings(self, asset: str, port: ET.Element) -> Iterator[Finding]:
        portid = int(port.get("portid", "0"))
        protocol = port.get("protocol", "tcp")
        svc_el = port.find("service")
        svc_name = svc_el.get("name") if svc_el is not None else None
        product = svc_el.get("product") if svc_el is not None else None
        version = svc_el.get("version") if svc_el is not None else None
        extra = svc_el.get("extrainfo") if svc_el is not None else None
        tunnel = svc_el.get("tunnel") if svc_el is not None else None

        service, category, tags = classify(portid, svc_name)
        if tunnel == "ssl":
            tags.append("encrypted")

        scripts = {s.get("id", ""): self.clip(s.get("output", "")) for s in port.findall("script")}
        banner_parts = [p for p in (product, version, extra) if p]
        banner = " ".join(banner_parts) if banner_parts else f"{service} (no fingerprint)"
        label = f"{service}: {product} {version}".strip() if product and version else service

        raw = {
            "port": portid,
            "protocol": protocol,
            "service": svc_name,
            "product": product,
            "version": version,
            "extrainfo": extra,
            "scripts": scripts,
        }

        yield Finding(
            asset=asset,
            category=category,
            title=f"Open {protocol}/{portid} ({label})",
            evidence=self.clip(banner),
            source=self.name,
            port=portid,
            protocol=protocol,
            service=service,
            product=product,
            version=version,
            raw=raw,
            tags=tags,
        )

        # A separate finding for web admin surfaces detected via http-title.
        title_out = scripts.get("http-title", "")
        if title_out and any(h in title_out.lower() for h in ADMIN_TITLE_HINTS):
            yield Finding(
                asset=asset,
                category=Category.ADMIN_PANEL,
                title=f"Administrative web interface on {protocol}/{portid}",
                evidence=self.clip(title_out),
                source=self.name,
                port=portid,
                protocol=protocol,
                service=service,
                raw=raw,
                tags=["web", "admin"],
            )
