"""Collector tests: each parser produces the expected normalized findings."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from aienum.collectors import BucketCollector, DnsCollector, HttpCollector, NmapCollector, TlsCollector
from aienum.collectors.http import parse_banner
from aienum.models import Category, Finding
from aienum.scope import Scope


def _by_title(findings: list[Finding], needle: str) -> list[Finding]:
    return [f for f in findings if needle.lower() in f.title.lower()]


# ---------------------------------------------------------------- Nmap -----
def test_nmap_parses_open_ports_and_fingerprints(samples: Path, scope: Scope) -> None:
    c = NmapCollector(scope)
    findings = c.collect(samples / "nmap.xml")
    ports = {(f.asset, f.port) for f in findings if f.category != Category.ADMIN_PANEL}
    assert ("203.0.113.22", 22) in ports
    assert ("203.0.113.37", 3389) in ports
    assert ("203.0.113.99", None) not in ports  # host was down

    ssh = next(f for f in findings if f.asset == "203.0.113.22" and f.port == 22)
    assert ssh.product == "OpenSSH" and ssh.version == "7.4"
    assert ssh.category == Category.REMOTE_ACCESS
    assert ssh.source == "nmap"

    rdp = next(f for f in findings if f.port == 3389)
    assert rdp.category == Category.REMOTE_ACCESS and "rdp" in rdp.tags
    redis = next(f for f in findings if f.port == 6379)
    assert redis.category == Category.DATABASE_EXPOSED and "unauthenticated" in redis.tags


def test_nmap_drops_out_of_scope_hosts(samples: Path, scope: Scope) -> None:
    c = NmapCollector(scope)
    findings = c.collect(samples / "nmap.xml")
    assert all(f.asset != "198.51.100.5" for f in findings)
    assert c.stats.assets_out_of_scope == ["198.51.100.5"]
    assert c.stats.assets_seen == 6


def test_nmap_admin_panel_from_http_title(samples: Path, scope: Scope) -> None:
    findings = NmapCollector(scope).collect(samples / "nmap.xml")
    admin = [f for f in findings if f.category == Category.ADMIN_PANEL]
    assert any(f.port == 8080 and "Jenkins" in f.evidence for f in admin)


def test_nmap_rejects_non_nmap_xml(tmp_path: Path, scope: Scope) -> None:
    bad = tmp_path / "x.xml"
    bad.write_text("<root/>", encoding="utf-8")
    with pytest.raises(ValueError):
        NmapCollector(scope).collect(bad)


# ----------------------------------------------------------------- DNS -----
def test_dns_findings(samples: Path, scope: Scope) -> None:
    findings = DnsCollector(scope).collect(samples / "dns.json")
    titles = {f.title for f in findings}
    assert "Dangling CNAME (subdomain takeover candidate)" in titles
    assert "Permissive SPF record allows spoofed mail" in titles
    assert "DMARC policy set to none (monitor only)" in titles
    assert "DNS zone transfer (AXFR) permitted" in titles

    internal = _by_title(findings, "internal address")
    assert [f.asset for f in internal] == ["intranet.example.com"]  # 203.0.113.x must NOT be flagged

    sensitive = {f.asset for f in _by_title(findings, "Sensitive hostname")}
    assert {"dev.example.com", "vpn.example.com", "db-backup.example.com"} <= sensitive
    assert "www.example.com" not in sensitive


# ---------------------------------------------------------------- HTTP -----
@pytest.mark.parametrize(
    "banner, expected",
    [
        ("Apache/2.4.49 (Unix)", ("Apache", "2.4.49")),
        ("nginx/1.24.0", ("nginx", "1.24.0")),
        ("PHP/5.6.40", ("PHP", "5.6.40")),
        ("Microsoft-IIS/10.0", ("Microsoft-IIS", "10.0")),
        ("cloudflare", (None, None)),
        ("", (None, None)),
    ],
)
def test_parse_banner(banner: str, expected: tuple) -> None:
    assert parse_banner(banner) == expected


def test_http_missing_headers_and_admin_paths(samples: Path, scope: Scope) -> None:
    findings = HttpCollector(scope).collect(samples / "http.json")

    dev = [f for f in findings if f.asset == "dev.example.com" and f.port == 80]
    missing = next(f for f in dev if f.category == Category.MISSING_HEADER)
    assert set(missing.raw["missing_headers"]) == {
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    }  # HSTS is not expected on plain HTTP
    assert any(f.category == Category.ADMIN_PANEL and "/admin/" in f.title for f in dev)
    assert any(f.category == Category.CLEARTEXT_PROTOCOL for f in dev)
    assert any("/.git/HEAD" in f.title for f in dev)
    assert any("Directory listing" in f.title for f in dev)

    banner = next(f for f in dev if f.title.startswith("Server banner"))
    assert (banner.product, banner.version) == ("Apache", "2.4.49")

    mail = [f for f in findings if f.asset == "mail.example.com"]
    assert not any(f.category == Category.MISSING_HEADER for f in mail)  # fully hardened
    assert all(f.asset != "portal.partner-example.net" for f in findings)


# ----------------------------------------------------------------- TLS -----
def test_tls_findings(samples: Path, scope: Scope) -> None:
    now = datetime(2026, 10, 17, tzinfo=timezone.utc)
    findings = TlsCollector(scope, now=now).collect(samples / "tls.json")
    dev = {f.title for f in findings if f.asset == "dev.example.com"}
    assert "TLS certificate has expired" in dev
    assert "Self-signed TLS certificate" in dev
    assert "Weak certificate key size" in dev
    assert "Certificate signed with a deprecated hash" in dev

    www = {f.title for f in findings if f.asset == "www.example.com"}
    assert "Legacy TLS/SSL protocol versions enabled" in www
    assert "2 weak cipher suite(s) accepted" in www
    assert "TLS certificate has expired" not in www

    mail = {f.title for f in findings if f.asset == "mail.example.com"}
    assert mail == {"Certificate name does not match host"}


def test_tls_expiring_soon(tmp_path: Path, scope: Scope) -> None:
    import json

    doc = [
        {
            "host": "www.example.com",
            "port": 443,
            "certificate": {"subject": "CN=www.example.com", "not_after": "2026-11-01T00:00:00Z", "san": ["www.example.com"]},
            "protocols": ["TLSv1.3"],
            "ciphers": [],
        }
    ]
    p = tmp_path / "tls.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    now = datetime(2026, 10, 20, tzinfo=timezone.utc)
    findings = TlsCollector(scope, now=now).collect(p)
    assert [f.title for f in findings] == ["TLS certificate expires soon"]
    assert "expiring" in findings[0].tags


# ------------------------------------------------------------- Buckets -----
def test_bucket_findings(samples: Path, scope: Scope) -> None:
    c = BucketCollector(scope)
    findings = c.collect(samples / "buckets.json")
    backups = [f for f in findings if "examplecorp-backups" in f.asset]
    assert any(f.category == Category.CLOUD_STORAGE_PUBLIC for f in backups)
    sensitive = next(f for f in backups if f.category == Category.INFO_DISCLOSURE)
    assert any(k.endswith("deploy_id_rsa") for k in sensitive.raw["sensitive_keys"])
    assert "sensitive-data" in sensitive.tags

    uploads = next(f for f in findings if "examplecorp-uploads" in f.asset)
    assert "public-write" in uploads.tags
    assert c.stats.assets_out_of_scope == ["partner-example-assets.s3.amazonaws.com"]


# ------------------------------------------------------------ evidence -----
def test_evidence_is_clipped_and_control_chars_removed(scope: Scope) -> None:
    from aienum.collectors.base import BaseCollector, MAX_EVIDENCE_LEN

    s = BaseCollector.clip("abc\x00\x1bdef" + "x" * 1000)
    assert "\x00" not in s and "\x1b" not in s
    assert len(s) == MAX_EVIDENCE_LEN
    assert s.endswith("...")
