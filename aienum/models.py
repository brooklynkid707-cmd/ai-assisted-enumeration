"""Common data model shared by collectors, the triage engine and reporters."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Category(str, Enum):
    """High-level classification of a finding.

    Categories are intentionally coarse. They drive scoring weights and attack
    path chaining; fine-grained detail lives in ``Finding.evidence``.
    """

    OPEN_PORT = "open_port"
    REMOTE_ACCESS = "remote_access"
    DATABASE_EXPOSED = "database_exposed"
    ADMIN_PANEL = "admin_panel"
    OUTDATED_SOFTWARE = "outdated_software"
    MISSING_HEADER = "missing_header"
    INFO_DISCLOSURE = "info_disclosure"
    TLS_WEAK = "tls_weak"
    TLS_EXPIRED = "tls_expired"
    DNS_EXPOSURE = "dns_exposure"
    CLOUD_STORAGE_PUBLIC = "cloud_storage_public"
    FILE_SHARING = "file_sharing"
    CLEARTEXT_PROTOCOL = "cleartext_protocol"


class Severity(str, Enum):
    """CVSS-like qualitative bands derived from the 0-10 numeric score."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        """Map a 0-10 score onto the CVSS v3 qualitative rating scale."""
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


@dataclass
class Finding:
    """One normalized observation about an asset.

    Attributes:
        asset: Hostname or IP the finding applies to (must be in scope).
        category: Coarse classification used by the triage engine.
        title: Short human readable summary.
        evidence: The concrete thing observed (banner, header name, cipher...).
        source: Name of the collector that produced the finding.
        port: TCP/UDP port, if the finding is tied to a service.
        protocol: ``tcp`` / ``udp`` / ``http`` etc.
        service: Service name as reported by the scanner (``ssh``, ``http``).
        product: Product name if fingerprinted (``OpenSSH``, ``Apache httpd``).
        version: Product version if fingerprinted.
        raw: Original parsed record, kept for auditability.
        tags: Free-form labels used for chaining and filtering.
    """

    asset: str
    category: Category
    title: str
    evidence: str
    source: str
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    product: str | None = None
    version: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        """Stable identifier derived from the finding's identity fields."""
        key = f"{self.asset}|{self.port}|{self.category.value}|{self.title}|{self.evidence}"
        return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]

    @property
    def location(self) -> str:
        """``asset:port`` or just ``asset`` when there is no port."""
        return f"{self.asset}:{self.port}" if self.port is not None else self.asset

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict."""
        data = asdict(self)
        data["category"] = self.category.value
        data["id"] = self.id
        return data


@dataclass
class TriageResult:
    """Scoring decision for a single finding."""

    finding: Finding
    score: float
    severity: Severity
    rationale: str
    attack_technique: str
    attack_technique_name: str
    remediation: str
    backend: str
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict."""
        return {
            "finding": self.finding.to_dict(),
            "score": round(self.score, 1),
            "severity": self.severity.value,
            "rationale": self.rationale,
            "attack_technique": self.attack_technique,
            "attack_technique_name": self.attack_technique_name,
            "remediation": self.remediation,
            "backend": self.backend,
            "confidence": self.confidence,
        }


@dataclass
class AttackPath:
    """An ordered chain of findings that together form a plausible intrusion."""

    asset: str
    steps: list[TriageResult]
    narrative: str
    score: float
    alternatives: list[TriageResult] = field(default_factory=list)

    @staticmethod
    def _step(s: TriageResult) -> dict[str, Any]:
        return {
            "id": s.finding.id,
            "title": s.finding.title,
            "location": s.finding.location,
            "technique": s.attack_technique,
            "score": round(s.score, 1),
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict."""
        return {
            "asset": self.asset,
            "score": round(self.score, 1),
            "narrative": self.narrative,
            "steps": [self._step(s) for s in self.steps],
            "alternative_footholds": [self._step(s) for s in self.alternatives],
        }
