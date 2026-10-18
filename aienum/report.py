"""Reporting: console table, JSON dump and executive Markdown report."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aienum import __version__
from aienum.attack_paths import to_mermaid
from aienum.collectors.base import CollectorStats
from aienum.models import AttackPath, Severity, TriageResult
from aienum.scope import Scope

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


@dataclass
class RunReport:
    """Everything a single run produced."""

    scope: Scope
    results: list[TriageResult]
    paths: list[AttackPath]
    collector_stats: list[CollectorStats]
    backend: str
    warnings: list[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ------------------------------------------------------------------
    def severity_counts(self) -> dict[str, int]:
        """Counts per severity band, always including zero bands."""
        c = Counter(r.severity for r in self.results)
        return {s.value: c.get(s, 0) for s in SEVERITY_ORDER}

    def assets(self) -> list[str]:
        """Sorted unique assets with at least one finding."""
        return sorted({r.finding.asset for r in self.results})

    def to_dict(self) -> dict[str, Any]:
        """Full JSON-serializable representation."""
        return {
            "tool": f"aienum {__version__}",
            "generated_at": self.generated_at.isoformat(),
            "engagement": self.scope.engagement,
            "authorized_by": self.scope.authorized_by,
            "backend": self.backend,
            "summary": {
                "assets": len(self.assets()),
                "findings": len(self.results),
                "severity": self.severity_counts(),
                "attack_paths": len(self.paths),
            },
            "collectors": [s.to_dict() for s in self.collector_stats],
            "warnings": self.warnings,
            "findings": [r.to_dict() for r in self.results],
            "attack_paths": [p.to_dict() for p in self.paths],
        }

    # ------------------------------------------------------------------
    def write_json(self, path: str | Path) -> Path:
        """Write the JSON report."""
        out = Path(path)
        out.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return out

    def write_markdown(self, path: str | Path) -> Path:
        """Write the executive Markdown report."""
        out = Path(path)
        out.write_text(self.to_markdown(), encoding="utf-8")
        return out

    # ------------------------------------------------------------------
    def to_console(self, limit: int = 25) -> str:
        """Fixed-width table suitable for a terminal."""
        counts = self.severity_counts()
        head = [
            f"aienum {__version__} - {self.scope.engagement}",
            f"backend={self.backend}  assets={len(self.assets())}  findings={len(self.results)}  "
            + "  ".join(f"{k}={v}" for k, v in counts.items()),
            "",
        ]
        for s in self.collector_stats:
            dropped = f"  dropped out-of-scope: {', '.join(s.assets_out_of_scope)}" if s.assets_out_of_scope else ""
            head.append(f"[{s.name:7s}] findings={s.findings:<3d} assets={s.assets_seen}{dropped}")
        for w in self.warnings:
            head.append(f"[warn   ] {w}")
        head.append("")

        cols = ("SCORE", "SEV", "ASSET:PORT", "FINDING", "ATT&CK")
        widths = (5, 8, 34, 58, 9)
        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        lines = [fmt.format(*cols), fmt.format(*("-" * w for w in widths))]
        for r in self.results[:limit]:
            lines.append(
                fmt.format(
                    f"{r.score:4.1f}",
                    r.severity.value,
                    _trunc(r.finding.location, widths[2]),
                    _trunc(r.finding.title, widths[3]),
                    r.attack_technique,
                )
            )
        if len(self.results) > limit:
            lines.append(f"... {len(self.results) - limit} more (see JSON/Markdown report)")

        paths = ["", "Top attack paths:"]
        for i, p in enumerate(self.paths[:3], start=1):
            paths.append(f"  {i}. [{p.score:.1f}] {p.narrative}")
        if not self.paths:
            paths.append("  (none)")
        return "\n".join(head + lines + paths)

    def to_markdown(self) -> str:
        """Executive report: summary, top risks, attack paths, remediation table."""
        counts = self.severity_counts()
        md: list[str] = []
        md.append(f"# Attack-Surface Triage Report - {self.scope.engagement}")
        md.append("")
        md.append(f"*Generated {self.generated_at.strftime('%Y-%m-%d %H:%M UTC')} by aienum {__version__} "
                  f"(triage backend: `{self.backend}`)*  ")
        if self.scope.authorized_by:
            md.append(f"*Authorized by: {self.scope.authorized_by}*")
        md.append("")

        md.append("## 1. Executive summary")
        md.append("")
        md.append(f"The assessment reviewed **{len(self.assets())} assets** and produced "
                  f"**{len(self.results)} findings**: {counts['critical']} critical, {counts['high']} high, "
                  f"{counts['medium']} medium, {counts['low']} low. "
                  f"{len(self.paths)} chained attack path(s) were identified.")
        md.append("")
        md.append("| Severity | Count |")
        md.append("|---|---|")
        for k, v in counts.items():
            md.append(f"| {k.capitalize()} | {v} |")
        md.append("")
        if self.warnings:
            md.append("> **Warnings**")
            for w in self.warnings:
                md.append(f"> - {w}")
            md.append("")

        md.append("## 2. Top risks")
        md.append("")
        md.append("| # | Score | Severity | Asset | Finding | Evidence | Likely next step (ATT&CK) |")
        md.append("|---|---|---|---|---|---|---|")
        for i, r in enumerate(self.results[:15], start=1):
            md.append(
                f"| {i} | {r.score:.1f} | {r.severity.value} | `{_md(r.finding.location)}` | {_md(r.finding.title)} | "
                f"{_md(_trunc(r.finding.evidence, 80))} | {r.attack_technique} {_md(r.attack_technique_name)} |"
            )
        md.append("")

        md.append("## 3. Attack paths")
        md.append("")
        if self.paths:
            for i, p in enumerate(self.paths[:5], start=1):
                md.append(f"**Path {i} - {_md(p.asset)} (score {p.score:.1f})**  ")
                md.append(_md(p.narrative))
                md.append("")
            md.append("```mermaid")
            md.append(to_mermaid(self.paths))
            md.append("```")
        else:
            md.append("No chained attack paths: no entry-point finding scored 4.0 or higher.")
        md.append("")

        md.append("## 4. Remediation plan")
        md.append("")
        md.append("| Priority | Asset | Finding | Remediation | Rationale |")
        md.append("|---|---|---|---|---|")
        for i, r in enumerate(self.results, start=1):
            if r.severity in (Severity.INFO,):
                continue
            md.append(
                f"| {i} | `{_md(r.finding.location)}` | {_md(r.finding.title)} | {_md(r.remediation)} | "
                f"{_md(_strip_trace(r.rationale))} |"
            )
        md.append("")

        md.append("## 5. Coverage and scope")
        md.append("")
        md.append("| Collector | Findings | Assets seen | Dropped (out of scope) |")
        md.append("|---|---|---|---|")
        for s in self.collector_stats:
            md.append(f"| {s.name} | {s.findings} | {s.assets_seen} | {', '.join(s.assets_out_of_scope) or '-'} |")
        md.append("")
        md.append("Assets outside the scope allowlist were discarded before triage and never contacted.")
        md.append("")
        md.append("## Appendix - all findings")
        md.append("")
        md.append("| ID | Score | Asset | Category | Title | Evidence | Backend |")
        md.append("|---|---|---|---|---|---|---|")
        for r in self.results:
            md.append(
                f"| `{r.finding.id}` | {r.score:.1f} | `{_md(r.finding.location)}` | {r.finding.category.value} | "
                f"{_md(r.finding.title)} | {_md(_trunc(r.finding.evidence, 100))} | {r.backend} |"
            )
        md.append("")
        return "\n".join(md)


def _trunc(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def _md(text: str) -> str:
    """Escape pipe characters and newlines so table cells stay intact."""
    return text.replace("|", "\\|").replace("\n", " ")


def _strip_trace(rationale: str) -> str:
    """Drop the trailing ``[base[...] -> ...]`` rule trace for the executive table."""
    idx = rationale.rfind(" [base[")
    return rationale[:idx] if idx > 0 else rationale
