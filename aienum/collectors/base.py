"""Base class shared by all collectors."""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from aienum.models import Finding
from aienum.scope import Scope

log = logging.getLogger(__name__)

# Evidence strings are capped at the collector boundary. This bounds report
# size and, more importantly, limits how much attacker-controlled text (banners,
# headers, bucket keys) can reach the LLM prompt.
MAX_EVIDENCE_LEN = 300


@dataclass
class CollectorStats:
    """Counters describing what a collector did."""

    name: str
    findings: int = 0
    assets_seen: int = 0
    assets_out_of_scope: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict."""
        return {
            "collector": self.name,
            "findings": self.findings,
            "assets_seen": self.assets_seen,
            "assets_out_of_scope": sorted(self.assets_out_of_scope),
        }


class BaseCollector(ABC):
    """Common scope gating and bookkeeping for collectors.

    Subclasses implement :meth:`_collect` and yield findings. The base class
    drops any finding whose asset is out of scope and records the drop.
    """

    name: str = "base"

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self.stats = CollectorStats(name=self.name)
        self._seen_assets: set[str] = set()

    def collect(self, source: str | Path) -> list[Finding]:
        """Parse ``source`` and return in-scope findings."""
        results: list[Finding] = []
        for finding in self._collect(Path(source)):
            if self._admit(finding.asset):
                results.append(finding)
        self.stats.findings = len(results)
        self.stats.assets_seen = len(self._seen_assets)
        return results

    def _admit(self, asset: str) -> bool:
        """Return True if asset is in scope; otherwise record and drop."""
        self._seen_assets.add(asset)
        if self.scope.contains(asset):
            return True
        if asset not in self.stats.assets_out_of_scope:
            self.stats.assets_out_of_scope.append(asset)
            log.warning("%s: dropping out-of-scope asset %s", self.name, asset)
        return False

    @abstractmethod
    def _collect(self, path: Path) -> Iterator[Finding]:
        """Yield raw findings from the artifact at ``path``."""

    @staticmethod
    def clip(text: Any, limit: int = MAX_EVIDENCE_LEN) -> str:
        """Normalize evidence text: strip control characters and cap length."""
        s = "" if text is None else str(text)
        s = "".join(ch if ch.isprintable() or ch in " \t" else "?" for ch in s)
        s = " ".join(s.split())
        if len(s) > limit:
            return s[: limit - 3] + "..."
        return s

    @staticmethod
    def load_json(path: Path) -> Any:
        """Read a JSON document from disk."""
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
