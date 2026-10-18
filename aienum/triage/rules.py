"""Deterministic, weighted-rule triage backend (the default).

The scoring table lives in ``aienum/data/rules.yaml`` and the version
knowledge base in ``aienum/data/version_kb.yaml`` so analysts can tune weights
without touching code. Every result carries a rationale string that explains
exactly which rule fired, which keeps the engine auditable - something an LLM
backend cannot fully promise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from aienum.models import Category, Finding, Severity, TriageResult
from aienum.triage.base import TriageBackend
from aienum.triage.versions import DATA_DIR, VersionKB

# Score ladder applied when the version KB has an opinion. A "notable" issue
# whose summary mentions code execution is promoted to NOTABLE_RCE_SCORE.
VERSION_SCORES = {"outdated": 5.5, "eol": 6.5, "notable": 8.0}
NOTABLE_RCE_SCORE = 9.0
RCE_KEYWORDS = ("rce", "code execution", "backdoor", "overflow")


class RulesTriage(TriageBackend):
    """Score findings with the YAML rule table plus the version KB."""

    name = "rules"

    def __init__(self, rules_path: str | Path | None = None, kb: VersionKB | None = None) -> None:
        path = Path(rules_path) if rules_path else DATA_DIR / "rules.yaml"
        with open(path, "r", encoding="utf-8") as fh:
            self.rules: dict[str, Any] = (yaml.safe_load(fh) or {}).get("categories", {})
        self.kb = kb or VersionKB()

    def triage(self, findings: list[Finding]) -> list[TriageResult]:
        """Score every finding deterministically."""
        return self.sort([self.score_one(f) for f in findings])

    # ------------------------------------------------------------------
    def score_one(self, f: Finding) -> TriageResult:
        """Apply category base, first matching modifier, then version KB."""
        rule = self.rules.get(f.category.value)
        if rule is None:
            return TriageResult(
                finding=f, score=1.0, severity=Severity.LOW,
                rationale=f"No rule for category {f.category.value}; default low.",
                attack_technique="T1595", attack_technique_name="Active Scanning",
                remediation="Review manually.", backend=self.name,
            )

        score = float(rule.get("base", 1.0))
        technique = str(rule.get("technique", "T1595"))
        technique_name = str(rule.get("technique_name", "Active Scanning"))
        rationale = str(rule.get("rationale", ""))
        remediation = str(rule.get("remediation", ""))
        fired = f"base[{f.category.value}]={score:.1f}"

        mod = self._match_modifier(f, rule.get("modifiers", []) or [])
        if mod is not None:
            score = float(mod.get("score", score))
            technique = str(mod.get("technique", technique))
            technique_name = str(mod.get("technique_name", technique_name))
            rationale = str(mod.get("rationale", rationale))
            remediation = str(mod.get("remediation", remediation))
            fired += f" -> modifier[{self._mod_label(mod)}]={score:.1f}"

        if f.category == Category.MISSING_HEADER:
            missing = f.raw.get("missing_headers", []) if isinstance(f.raw, dict) else []
            score = min(float(rule.get("max", 4.5)), score + float(rule.get("per_missing", 0.5)) * len(missing))
            fired += f" + {len(missing)} headers -> {score:.1f}"

        # Version knowledge base applies to any finding carrying a fingerprint.
        verdict = self.kb.lookup(f.product, f.version)
        if verdict is not None and verdict.status in VERSION_SCORES:
            vscore = VERSION_SCORES[verdict.status]
            if verdict.status == "notable" and verdict.cve == "EOL":
                vscore = VERSION_SCORES["eol"]
            elif verdict.status == "notable" and any(k in verdict.detail.lower() for k in RCE_KEYWORDS):
                vscore = NOTABLE_RCE_SCORE
            if vscore > score:
                score = vscore
                technique, technique_name = "T1190", "Exploit Public-Facing Application"
                rationale = f"{verdict.detail}. " + (f"Reference: {verdict.cve}. " if verdict.cve else "") + \
                    "Attackers match banners to public exploits before any active probing."
                remediation = f"Upgrade {verdict.product} to a supported release and suppress version banners."
                fired += f" -> version_kb[{verdict.status}]={vscore:.1f}"
            else:
                rationale += f" Version check: {verdict.detail}."
        elif verdict is not None:
            rationale += f" Version check: {verdict.detail}."

        score = max(0.0, min(10.0, round(score, 1)))
        return TriageResult(
            finding=f,
            score=score,
            severity=Severity.from_score(score),
            rationale=f"{rationale} [{fired}]",
            attack_technique=technique,
            attack_technique_name=technique_name,
            remediation=remediation,
            backend=self.name,
        )

    @staticmethod
    def _match_modifier(f: Finding, modifiers: list[dict[str, Any]]) -> dict[str, Any] | None:
        tags = set(f.tags)
        for mod in modifiers:
            if "tag" in mod and mod["tag"] in tags:
                return mod
            if "service" in mod and f.service == mod["service"]:
                return mod
            if "port" in mod and f.port == int(mod["port"]):
                return mod
        return None

    @staticmethod
    def _mod_label(mod: dict[str, Any]) -> str:
        for k in ("tag", "service", "port"):
            if k in mod:
                return f"{k}={mod[k]}"
        return "?"
