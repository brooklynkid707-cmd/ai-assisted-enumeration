"""Triage backends: deterministic rules (default) and optional LLM."""

from aienum.triage.base import TriageBackend
from aienum.triage.llm import LlmTriage
from aienum.triage.rules import RulesTriage
from aienum.triage.versions import VersionKB, compare_versions

__all__ = ["TriageBackend", "RulesTriage", "LlmTriage", "VersionKB", "compare_versions", "get_backend"]


def get_backend(name: str = "rules") -> TriageBackend:
    """Return a triage backend by name (``rules`` or ``llm``)."""
    if name == "rules":
        return RulesTriage()
    if name == "llm":
        return LlmTriage()
    raise ValueError(f"Unknown triage backend: {name!r} (expected 'rules' or 'llm')")
