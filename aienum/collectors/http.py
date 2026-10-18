"""HTTP header / banner JSON collector.

Expected input: a list of endpoint observations::

    [
      {
        "url": "https://www.example.com/",
        "host": "www.example.com",
        "port": 443,
        "scheme": "https",
        "status": 200,
        "title": "Example Corp",
        "headers": {"Server": "nginx/1.24.0", "Strict-Transport-Security": "max-age=63072000"},
        "paths": [{"path": "/admin/", "status": 200, "title": "Admin Login"}]
      }
    ]

Findings raised:

* missing security headers (CSP, HSTS, X-Frame-Options, ...) -> missing_header
* ``Server`` / ``X-Powered-By`` banners with versions          -> outdated_software (scored against the version KB)
* technology disclosure headers                                -> info_disclosure
* admin / login paths                                          -> admin_panel
* exposed ``.git``, ``.env``, backup files, directory listings  -> info_disclosure
* login forms served over plain HTTP                           -> cleartext_protocol
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator

from aienum.collectors.base import BaseCollector
from aienum.models import Category, Finding

# Header -> (why it matters). HSTS is only expected on HTTPS endpoints.
SECURITY_HEADERS: dict[str, str] = {
    "content-security-policy": "no CSP; XSS and injection impact is unmitigated",
    "strict-transport-security": "no HSTS; downgrade/SSL-strip attacks possible",
    "x-frame-options": "no X-Frame-Options; clickjacking possible",
    "x-content-type-options": "no X-Content-Type-Options; MIME sniffing possible",
    "referrer-policy": "no Referrer-Policy; URL data may leak to third parties",
}

DISCLOSURE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-generator", "x-backend-server")

ADMIN_PATH_RE = re.compile(
    r"/(admin|administrator|manager|console|dashboard|phpmyadmin|wp-admin|jenkins|login)(/|$|\.)",
    re.IGNORECASE,
)
SENSITIVE_FILE_RE = re.compile(
    r"/(\.git|\.env|\.svn|backup|\.bak|config\.php\.bak|web\.config|phpinfo\.php|server-status)(/|$)",
    re.IGNORECASE,
)

# "Apache/2.4.49 (Unix)" -> ("Apache", "2.4.49") ; "nginx/1.24.0" -> ("nginx", "1.24.0")
BANNER_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 _\-\.]*?)[/ ]v?(\d+(?:\.\d+){1,3})")


def parse_banner(banner: str) -> tuple[str | None, str | None]:
    """Extract ``(product, version)`` from a Server/X-Powered-By banner."""
    m = BANNER_RE.match(banner or "")
    if not m:
        return None, None
    return m.group(1).strip(), m.group(2)


class HttpCollector(BaseCollector):
    """Parse HTTP endpoint observations into findings."""

    name = "http"

    def _collect(self, path: Path) -> Iterator[Finding]:
        data = self.load_json(path)
        endpoints = data.get("endpoints", data) if isinstance(data, dict) else data
        for ep in endpoints:
            yield from self._endpoint(ep)

    def _endpoint(self, ep: dict[str, Any]) -> Iterator[Finding]:
        host = str(ep.get("host", "")).lower()
        if not host:
            return
        port = int(ep.get("port", 80))
        scheme = str(ep.get("scheme", "https" if port == 443 else "http")).lower()
        url = str(ep.get("url", f"{scheme}://{host}:{port}/"))
        headers = {str(k).lower(): str(v) for k, v in (ep.get("headers") or {}).items()}
        raw = {"url": url, "status": ep.get("status"), "headers": headers}
        common = dict(asset=host, source=self.name, port=port, protocol=scheme, service="http")

        # --- Missing security headers (one aggregate finding per endpoint) ---
        missing = [
            h
            for h in SECURITY_HEADERS
            if h not in headers and not (h == "strict-transport-security" and scheme != "https")
        ]
        if missing:
            yield Finding(
                category=Category.MISSING_HEADER,
                title=f"Missing {len(missing)} security header(s) on {url}",
                evidence=self.clip("; ".join(SECURITY_HEADERS[h] for h in missing)),
                raw={**raw, "missing_headers": missing},
                tags=["web"] + missing,
                **common,
            )

        # --- Server banner / version ---
        server = headers.get("server", "")
        product, version = parse_banner(server)
        if server:
            yield Finding(
                category=Category.OUTDATED_SOFTWARE if version else Category.INFO_DISCLOSURE,
                title=f"Server banner {server.split(' ')[0]} on {url}",
                evidence=self.clip(f"Server: {server}"),
                product=product,
                version=version,
                raw=raw,
                tags=["web", "banner"],
                **common,
            )

        # --- Technology disclosure headers ---
        for h in DISCLOSURE_HEADERS:
            if h in headers:
                p, v = parse_banner(headers[h])
                yield Finding(
                    category=Category.OUTDATED_SOFTWARE if v else Category.INFO_DISCLOSURE,
                    title=f"Technology disclosure {h}: {headers[h].split(' ')[0]} on {url}",
                    evidence=self.clip(f"{h}: {headers[h]}"),
                    product=p,
                    version=v,
                    raw=raw,
                    tags=["web", "banner"],
                    **common,
                )

        # --- Discovered paths ---
        for item in ep.get("paths") or []:
            p = str(item.get("path", ""))
            status = int(item.get("status", 0))
            title = str(item.get("title", ""))
            if status not in (200, 301, 302, 401, 403):
                continue
            if ADMIN_PATH_RE.search(p):
                tags = ["web", "admin"]
                if scheme == "http":
                    tags.append("cleartext")
                yield Finding(
                    category=Category.ADMIN_PANEL,
                    title=f"Administrative interface reachable at {p}",
                    evidence=self.clip(f"{scheme}://{host}:{port}{p} -> {status} {title}".strip()),
                    raw={**raw, "path": item},
                    tags=tags,
                    **common,
                )
                if scheme == "http" and status == 200:
                    yield Finding(
                        category=Category.CLEARTEXT_PROTOCOL,
                        title=f"Login/admin page served over plain HTTP at {p}",
                        evidence=self.clip(f"http://{host}:{port}{p} (credentials would transit unencrypted)"),
                        raw={**raw, "path": item},
                        tags=["web", "cleartext", "credentials"],
                        **common,
                    )
            elif SENSITIVE_FILE_RE.search(p) and status == 200:
                yield Finding(
                    category=Category.INFO_DISCLOSURE,
                    title=f"Sensitive file or directory exposed at {p}",
                    evidence=self.clip(f"{scheme}://{host}:{port}{p} -> {status} {title}".strip()),
                    raw={**raw, "path": item},
                    tags=["web", "sensitive-file"],
                    **common,
                )
            elif item.get("directory_listing"):
                yield Finding(
                    category=Category.INFO_DISCLOSURE,
                    title=f"Directory listing enabled at {p}",
                    evidence=self.clip(f"{scheme}://{host}:{port}{p} -> index of /"),
                    raw={**raw, "path": item},
                    tags=["web", "directory-listing"],
                    **common,
                )
