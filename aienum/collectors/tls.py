"""TLS scan JSON collector.

Expected input (the shape produced by most TLS scanners after light
post-processing, and by ``scripts/generate_sample_data.py``)::

    [
      {
        "host": "www.example.com",
        "port": 443,
        "certificate": {
          "subject": "CN=www.example.com",
          "issuer": "CN=Example Issuing CA",
          "not_before": "2025-01-01T00:00:00Z",
          "not_after": "2026-01-01T00:00:00Z",
          "san": ["www.example.com"],
          "self_signed": false,
          "key_bits": 2048,
          "signature_algorithm": "sha256WithRSAEncryption"
        },
        "protocols": ["TLSv1.2", "TLSv1.3"],
        "ciphers": ["TLS_AES_256_GCM_SHA384"]
      }
    ]

Findings raised:

* expired / expiring-soon certificates          -> tls_expired
* self-signed, hostname mismatch, weak key, SHA-1 -> tls_weak
* legacy protocols (SSLv2/3, TLS 1.0/1.1)         -> tls_weak
* weak cipher suites (RC4, DES/3DES, NULL, EXPORT) -> tls_weak
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from aienum.collectors.base import BaseCollector
from aienum.models import Category, Finding
from aienum.scope import Scope

LEGACY_PROTOCOLS = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}
WEAK_CIPHER_MARKERS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "ANON", "MD5", "RC2")
EXPIRING_SOON_DAYS = 30


def parse_ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp (``Z`` suffix accepted) into an aware datetime."""
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class TlsCollector(BaseCollector):
    """Parse TLS scan results into findings."""

    name = "tls"

    def __init__(self, scope: Scope, now: datetime | None = None) -> None:
        super().__init__(scope)
        self.now = now or datetime.now(timezone.utc)

    def _collect(self, path: Path) -> Iterator[Finding]:
        data = self.load_json(path)
        entries = data.get("hosts", data) if isinstance(data, dict) else data
        for entry in entries:
            yield from self._host(entry)

    def _host(self, entry: dict[str, Any]) -> Iterator[Finding]:
        host = str(entry.get("host", "")).lower()
        if not host:
            return
        port = int(entry.get("port", 443))
        cert = entry.get("certificate") or {}
        common = dict(asset=host, source=self.name, port=port, protocol="tcp", service="tls")
        raw = {"host": host, "port": port, "certificate": cert}

        # --- Certificate validity ---
        not_after = cert.get("not_after")
        if not_after:
            try:
                expiry = parse_ts(str(not_after))
            except ValueError:
                expiry = None
            if expiry is not None:
                if expiry < self.now:
                    days = (self.now - expiry).days
                    yield Finding(
                        category=Category.TLS_EXPIRED,
                        title="TLS certificate has expired",
                        evidence=self.clip(f"{cert.get('subject', '?')} expired {days} day(s) ago ({not_after})"),
                        raw=raw,
                        tags=["tls", "certificate", "expired"],
                        **common,
                    )
                elif expiry - self.now < timedelta(days=EXPIRING_SOON_DAYS):
                    days = (expiry - self.now).days
                    yield Finding(
                        category=Category.TLS_EXPIRED,
                        title="TLS certificate expires soon",
                        evidence=self.clip(f"{cert.get('subject', '?')} expires in {days} day(s) ({not_after})"),
                        raw=raw,
                        tags=["tls", "certificate", "expiring"],
                        **common,
                    )

        if cert.get("self_signed"):
            yield Finding(
                category=Category.TLS_WEAK,
                title="Self-signed TLS certificate",
                evidence=self.clip(f"issuer == subject: {cert.get('issuer', '?')}"),
                raw=raw,
                tags=["tls", "certificate", "self-signed"],
                **common,
            )

        san = [str(s).lower() for s in (cert.get("san") or [])]
        subject_cn = str(cert.get("subject", "")).lower().replace("cn=", "").strip()
        names = set(san) | ({subject_cn} if subject_cn else set())
        if names and not self._name_matches(host, names):
            yield Finding(
                category=Category.TLS_WEAK,
                title="Certificate name does not match host",
                evidence=self.clip(f"host {host} not covered by {sorted(names)}"),
                raw=raw,
                tags=["tls", "certificate", "mismatch"],
                **common,
            )

        key_bits = cert.get("key_bits")
        if isinstance(key_bits, int) and key_bits < 2048:
            yield Finding(
                category=Category.TLS_WEAK,
                title="Weak certificate key size",
                evidence=self.clip(f"{key_bits}-bit key (minimum recommended: 2048)"),
                raw=raw,
                tags=["tls", "certificate", "weak-key"],
                **common,
            )

        sig = str(cert.get("signature_algorithm", "")).lower()
        if sig.startswith(("sha1", "md5")):
            yield Finding(
                category=Category.TLS_WEAK,
                title="Certificate signed with a deprecated hash",
                evidence=self.clip(f"signature_algorithm={cert.get('signature_algorithm')}"),
                raw=raw,
                tags=["tls", "certificate", "weak-hash"],
                **common,
            )

        # --- Protocols ---
        legacy = [p for p in (entry.get("protocols") or []) if str(p).upper() in LEGACY_PROTOCOLS]
        if legacy:
            yield Finding(
                category=Category.TLS_WEAK,
                title="Legacy TLS/SSL protocol versions enabled",
                evidence=self.clip(", ".join(str(p) for p in legacy)),
                raw={**raw, "protocols": entry.get("protocols")},
                tags=["tls", "protocol", "legacy"],
                **common,
            )

        # --- Ciphers ---
        weak = [
            c for c in (entry.get("ciphers") or []) if any(m in str(c).upper() for m in WEAK_CIPHER_MARKERS)
        ]
        if weak:
            yield Finding(
                category=Category.TLS_WEAK,
                title=f"{len(weak)} weak cipher suite(s) accepted",
                evidence=self.clip(", ".join(str(c) for c in weak[:6])),
                raw={**raw, "ciphers": entry.get("ciphers")},
                tags=["tls", "cipher", "weak"],
                **common,
            )

    @staticmethod
    def _name_matches(host: str, names: set[str]) -> bool:
        for n in names:
            if n == host:
                return True
            if n.startswith("*.") and host.endswith(n[1:]) and host.count(".") == n.count("."):
                return True
        return False
