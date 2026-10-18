"""Live TCP connect scanner with passive banner grab (stdlib ``socket`` only).

This collector is deliberately conservative:

* it refuses to run unless the target is in scope **and** the scope file sets
  ``allow_live: true``;
* it performs a full TCP handshake (connect scan) and never crafts raw packets;
* it reads whatever the service volunteers in the first second, and for ports
  that look like HTTP it sends a single ``HEAD / HTTP/1.0`` request;
* it rate-limits with a bounded thread pool and short timeouts.

It is intended for lab validation against hosts you control (the test-suite
exercises it against a listener on 127.0.0.1).
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterator

from aienum.collectors.base import BaseCollector
from aienum.collectors.http import parse_banner
from aienum.collectors.services import classify
from aienum.models import Category, Finding
from aienum.scope import Scope

HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8443, 8888, 443}


def parse_ports(spec: str) -> list[int]:
    """Parse ``"22,80,1000-1024"`` into a sorted list of unique ports."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, hi_s = chunk.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(chunk))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Port(s) out of range: {bad}")
    return sorted(ports)


class LiveCollector(BaseCollector):
    """TCP connect scan + banner grab against a single in-scope host."""

    name = "live"

    def __init__(
        self,
        scope: Scope,
        target: str,
        ports: list[int],
        timeout: float = 1.0,
        workers: int = 32,
    ) -> None:
        super().__init__(scope)
        # Authorization checks happen at construction so nothing is ever sent
        # to a host that is not explicitly authorized.
        scope.enforce_live()
        scope.enforce(target, context="live scan")
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.workers = max(1, min(workers, 64))

    def scan(self) -> list[Finding]:
        """Run the scan. ``collect()`` is an alias that ignores its path."""
        return self.collect(Path("-"))

    def _collect(self, path: Path) -> Iterator[Finding]:
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(self._probe, p): p for p in self.ports}
            results: list[tuple[int, str | None]] = []
            for fut in as_completed(futures):
                port, banner = fut.result()
                if banner is not None:
                    results.append((port, banner))
        for port, banner in sorted(results):
            yield from self._to_findings(port, banner)

    def _probe(self, port: int) -> tuple[int, str | None]:
        """Return ``(port, banner)``; banner is ``None`` when the port is closed."""
        try:
            with socket.create_connection((self.target, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                banner = b""
                try:
                    if port in HTTP_PORTS:
                        # HTTP servers speak second: send one harmless HEAD request.
                        sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + self.target.encode() + b"\r\n\r\n")
                        banner = sock.recv(1024)
                    else:
                        # Everything else: wait for whatever the service volunteers.
                        banner = sock.recv(512)
                except (socket.timeout, OSError):
                    pass
                return port, banner.decode("utf-8", errors="replace")
        except (socket.timeout, ConnectionRefusedError, OSError):
            return port, None

    def _to_findings(self, port: int, banner: str) -> Iterator[Finding]:
        service, category, tags = classify(port, self._guess_service(banner))
        product, version = self._fingerprint(banner)
        raw = {"port": port, "banner": banner[:1024]}
        evidence = self.clip(banner) if banner.strip() else f"{service} (no banner within {self.timeout}s)"
        label = f"{service}: {product} {version}" if product and version else service
        yield Finding(
            asset=self.target,
            category=category,
            title=f"Open tcp/{port} ({label})",
            evidence=evidence,
            source=self.name,
            port=port,
            protocol="tcp",
            service=service,
            product=product,
            version=version,
            raw=raw,
            tags=tags,
        )
        if product and version:
            yield Finding(
                asset=self.target,
                category=Category.OUTDATED_SOFTWARE,
                title=f"Version banner {product} {version} on tcp/{port}",
                evidence=self.clip(f"{product} {version}"),
                source=self.name,
                port=port,
                protocol="tcp",
                service=service,
                product=product,
                version=version,
                raw=raw,
                tags=["banner"],
            )

    @staticmethod
    def _guess_service(banner: str) -> str | None:
        b = banner.upper()
        if b.startswith("SSH-"):
            return "ssh"
        if b.startswith("HTTP/"):
            return "http"
        if b.startswith("220") and "FTP" in b:
            return "ftp"
        if b.startswith("220") and ("SMTP" in b or "ESMTP" in b):
            return "smtp"
        if "MYSQL" in b or "MARIADB" in b:
            return "mysql"
        return None

    @staticmethod
    def _fingerprint(banner: str) -> tuple[str | None, str | None]:
        """Best-effort ``(product, version)`` extraction from a banner."""
        if banner.upper().startswith("SSH-"):
            # SSH-2.0-OpenSSH_7.4 -> ("OpenSSH", "7.4")
            parts = banner.strip().split("-", 2)
            if len(parts) == 3 and "_" in parts[2]:
                prod, ver = parts[2].split("_", 1)
                return prod, ver.split()[0]
            return None, None
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                return parse_banner(line.split(":", 1)[1].strip())
        if banner.startswith("220"):
            return parse_banner(banner[3:].strip(" -"))
        return None, None
