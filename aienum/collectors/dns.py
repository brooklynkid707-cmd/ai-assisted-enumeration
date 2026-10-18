"""Subdomain / DNS record JSON collector.

Expected input (produced by any enumeration tool, or by
``scripts/generate_sample_data.py``)::

    {
      "domain": "example.com",
      "records": [
        {"name": "www.example.com", "type": "A", "value": "203.0.113.10"},
        {"name": "dev.example.com", "type": "A", "value": "203.0.113.22"},
        {"name": "old.example.com", "type": "CNAME", "value": "old.s3-website-us-east-1.amazonaws.com"},
        {"name": "example.com", "type": "TXT", "value": "v=spf1 +all"}
      ],
      "zone_transfer": {"attempted": true, "allowed": false, "server": "ns1.example.com"}
    }

Findings raised:

* sensitive-looking hostnames (dev, staging, vpn, admin...)    -> dns_exposure
* records pointing at RFC 1918 addresses (internal IP leakage) -> info_disclosure
* CNAMEs to unclaimed third-party services (takeover candidates) -> dns_exposure
* permissive SPF (``+all``) / DMARC ``p=none``                    -> dns_exposure
* AXFR zone transfer allowed                                      -> info_disclosure
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterator

from aienum.collectors.base import BaseCollector
from aienum.models import Category, Finding

SENSITIVE_LABELS = {
    "dev": "development",
    "staging": "staging",
    "stage": "staging",
    "test": "test",
    "uat": "acceptance-test",
    "qa": "qa",
    "vpn": "vpn-gateway",
    "admin": "admin",
    "intranet": "intranet",
    "jenkins": "ci-server",
    "git": "source-control",
    "gitlab": "source-control",
    "backup": "backup",
    "old": "legacy",
    "legacy": "legacy",
    "owa": "webmail",
    "remote": "remote-access",
    "rdp": "remote-access",
    "citrix": "remote-access",
}

# CNAME targets that are commonly abandoned and claimable by third parties.
TAKEOVER_SUFFIXES = (
    ".s3-website-us-east-1.amazonaws.com",
    ".s3.amazonaws.com",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".github.io",
    ".cloudfront.net",
)


# Explicit RFC 1918 / loopback / link-local ranges. ``ip_address.is_private`` is
# deliberately NOT used: Python 3.13 also reports the RFC 5737 documentation
# ranges (203.0.113.0/24 etc.) as private, which would flag every synthetic host.
INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")
]


def _label_parts(label: str) -> list[str]:
    """Split ``db-backup2`` into ``["db-backup2", "db", "backup"]`` for keyword matching."""
    parts = [label]
    for piece in re.split(r"[-_.]", label):
        stripped = piece.rstrip("0123456789")
        if stripped:
            parts.append(stripped)
    return parts


def is_internal_address(value: str) -> bool:
    """True when ``value`` is an RFC 1918, loopback or link-local address."""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return any(addr in net for net in INTERNAL_NETS)


class DnsCollector(BaseCollector):
    """Parse a DNS/subdomain enumeration JSON document."""

    name = "dns"

    def _collect(self, path: Path) -> Iterator[Finding]:
        data = self.load_json(path)
        domain = str(data.get("domain", "")).lower().rstrip(".")
        records = data.get("records", []) or []

        for rec in records:
            name = str(rec.get("name", "")).lower().rstrip(".")
            rtype = str(rec.get("type", "")).upper()
            value = str(rec.get("value", ""))
            if not name:
                continue
            raw = {"name": name, "type": rtype, "value": value}

            # Hostname hygiene: non-production or sensitive labels exposed publicly.
            # "db-backup" and "vpn2" should match "backup" and "vpn".
            label = name.split(".")[0]
            hit = next(
                (SENSITIVE_LABELS[p] for p in _label_parts(label) if p in SENSITIVE_LABELS),
                None,
            )
            if rtype in {"A", "AAAA", "CNAME"} and hit:
                yield Finding(
                    asset=name,
                    category=Category.DNS_EXPOSURE,
                    title=f"Sensitive hostname published in DNS ({hit})",
                    evidence=self.clip(f"{name} {rtype} {value}"),
                    source=self.name,
                    raw=raw,
                    tags=["dns", hit],
                )

            # Internal address leakage.
            if rtype in {"A", "AAAA"}:
                if is_internal_address(value):
                    yield Finding(
                        asset=name,
                        category=Category.INFO_DISCLOSURE,
                        title="Public DNS record resolves to an internal address",
                        evidence=self.clip(f"{name} {rtype} {value}"),
                        source=self.name,
                        raw=raw,
                        tags=["dns", "internal-ip"],
                    )

            # Dangling CNAME / subdomain takeover candidate.
            if rtype == "CNAME":
                target = value.lower().rstrip(".")
                dangling = bool(rec.get("dangling", False))
                if dangling or (
                    target.endswith(TAKEOVER_SUFFIXES) and rec.get("resolves") is False
                ):
                    yield Finding(
                        asset=name,
                        category=Category.DNS_EXPOSURE,
                        title="Dangling CNAME (subdomain takeover candidate)",
                        evidence=self.clip(f"{name} CNAME {target} (target does not resolve)"),
                        source=self.name,
                        raw=raw,
                        tags=["dns", "takeover"],
                    )

            # Email authentication posture.
            if rtype == "TXT":
                lowered = value.lower()
                if lowered.startswith("v=spf1") and ("+all" in lowered or "?all" in lowered):
                    yield Finding(
                        asset=name,
                        category=Category.DNS_EXPOSURE,
                        title="Permissive SPF record allows spoofed mail",
                        evidence=self.clip(value),
                        source=self.name,
                        raw=raw,
                        tags=["dns", "email", "spoofing"],
                    )
                if lowered.startswith("v=dmarc1") and "p=none" in lowered.replace(" ", ""):
                    yield Finding(
                        asset=name.removeprefix("_dmarc."),
                        category=Category.DNS_EXPOSURE,
                        title="DMARC policy set to none (monitor only)",
                        evidence=self.clip(value),
                        source=self.name,
                        raw=raw,
                        tags=["dns", "email", "spoofing"],
                    )

        zt = data.get("zone_transfer") or {}
        if zt.get("allowed"):
            yield Finding(
                asset=domain or str(zt.get("server", "")),
                category=Category.INFO_DISCLOSURE,
                title="DNS zone transfer (AXFR) permitted",
                evidence=self.clip(f"AXFR against {zt.get('server', '?')} returned the full zone"),
                source=self.name,
                port=53,
                protocol="tcp",
                service="dns",
                raw={"zone_transfer": zt},
                tags=["dns", "axfr"],
            )
