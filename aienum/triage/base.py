"""Abstract triage backend."""

from __future__ import annotations

from abc import ABC, abstractmethod

from aienum.models import Finding, TriageResult


class TriageBackend(ABC):
    """Assigns a score, rationale, ATT&CK technique and remediation to findings."""

    name: str = "base"

    @abstractmethod
    def triage(self, findings: list[Finding]) -> list[TriageResult]:
        """Score every finding. Results are returned sorted by score, descending."""

    @staticmethod
    def sort(results: list[TriageResult]) -> list[TriageResult]:
        """Deterministic ordering: score desc, then asset, port, title."""
        return sorted(
            results,
            key=lambda r: (-r.score, r.finding.asset, r.finding.port or 0, r.finding.title),
        )
