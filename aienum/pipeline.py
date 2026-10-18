"""Orchestration: collect -> normalize -> triage -> chain -> report."""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path

from aienum.attack_paths import build_attack_paths
from aienum.collectors import (
    BaseCollector,
    BucketCollector,
    CollectorStats,
    DnsCollector,
    HttpCollector,
    LiveCollector,
    NmapCollector,
    TlsCollector,
)
from aienum.collectors.live import parse_ports
from aienum.models import Finding
from aienum.normalize import AssetResolver, dedupe
from aienum.report import RunReport
from aienum.scope import Scope
from aienum.triage import get_backend
from aienum.triage.llm import LlmTriage
from aienum.triage.sanitize import looks_like_injection

log = logging.getLogger(__name__)


def run_pipeline(
    scope: Scope,
    nmap: str | Path | None = None,
    dns: str | Path | None = None,
    http: str | Path | None = None,
    tls: str | Path | None = None,
    buckets: str | Path | None = None,
    backend: str = "rules",
    now: datetime | None = None,
) -> RunReport:
    """Run the artifact-based pipeline and return a :class:`RunReport`."""
    findings: list[Finding] = []
    stats: list[CollectorStats] = []
    warnings: list[str] = []

    jobs: list[tuple[BaseCollector, str | Path | None]] = [
        (NmapCollector(scope), nmap),
        (DnsCollector(scope), dns),
        (HttpCollector(scope), http),
        (TlsCollector(scope, now=now), tls),
        (BucketCollector(scope), buckets),
    ]
    for collector, path in jobs:
        if not path:
            continue
        findings.extend(collector.collect(path))
        stats.append(collector.stats)
        for asset in collector.stats.assets_out_of_scope:
            warnings.append(f"{collector.name}: asset '{asset}' is outside the scope file and was discarded.")

    return _finish(scope, findings, stats, warnings, backend, dns)


def run_live(
    scope: Scope,
    target: str,
    ports: str = "1-1024",
    timeout: float = 1.0,
    backend: str = "rules",
) -> RunReport:
    """Run a scope-gated live TCP connect scan and triage its results."""
    collector = LiveCollector(scope, target=target, ports=parse_ports(ports), timeout=timeout)
    findings = collector.scan()
    return _finish(scope, findings, [collector.stats], [], backend, None)


def _finish(
    scope: Scope,
    findings: list[Finding],
    stats: list[CollectorStats],
    warnings: list[str],
    backend: str,
    dns: str | Path | None,
) -> RunReport:
    findings = dedupe(findings)
    # Flag evidence that looks like a prompt-injection attempt no matter which
    # backend runs: an analyst should know a target is trying to game the triage.
    for f in findings:
        if looks_like_injection(f.evidence) and "possible-prompt-injection" not in f.tags:
            f.tags.append("possible-prompt-injection")
            warnings.append(
                f"{f.source}: evidence from {f.location} matches prompt-injection heuristics "
                f"(tagged; it will be redacted before any LLM call)."
            )
    engine = get_backend(backend)
    results = engine.triage(findings)
    if isinstance(engine, LlmTriage):
        warnings.extend(engine.warnings)
        if not engine.configured:
            backend = "rules (llm fallback)"
    resolver = AssetResolver.from_dns_json(dns)
    paths = build_attack_paths(results, resolver)
    return RunReport(
        scope=scope,
        results=results,
        paths=paths,
        collector_stats=stats,
        backend=backend,
        warnings=warnings,
    )
