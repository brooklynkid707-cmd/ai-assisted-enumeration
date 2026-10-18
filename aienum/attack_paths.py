"""Attack-path builder: chain related findings into ranked intrusion narratives.

The model is a small directed graph per asset:

    [recon] -> [entry point] -> [amplifier]* -> [impact]*

* **entry points** are findings that give an attacker a foothold on their
  own: remote access, admin panels, exploitable versions, database and file
  sharing listeners, cleartext logins, public buckets;
* **amplifiers** make the entry easier or worse but are rarely sufficient
  alone: weak/expired TLS, missing headers, banner disclosure;
* **impacts** are what the attacker gets: sensitive files, data in buckets,
  database access.

One path is built per asset, seeded by that asset's highest-scoring entry
point; other entry points on the same asset are counted as alternative
footholds. The path score starts from the entry score and grows with each
chained step, capped at 10. Paths are ranked and rendered as Mermaid for the
Markdown report.
"""

from __future__ import annotations

from collections import defaultdict

from aienum.models import AttackPath, Category, TriageResult
from aienum.normalize import AssetResolver

ENTRY_CATEGORIES = {
    Category.REMOTE_ACCESS,
    Category.ADMIN_PANEL,
    Category.DATABASE_EXPOSED,
    Category.FILE_SHARING,
    Category.CLEARTEXT_PROTOCOL,
    Category.CLOUD_STORAGE_PUBLIC,
}
AMPLIFIER_CATEGORIES = {
    Category.TLS_WEAK,
    Category.TLS_EXPIRED,
    Category.MISSING_HEADER,
    Category.INFO_DISCLOSURE,
    Category.OUTDATED_SOFTWARE,
    Category.OPEN_PORT,
}
IMPACT_TAGS = {"sensitive-file", "sensitive-data", "database", "credentials"}
MIN_ENTRY_SCORE = 4.0
EXPLOITABLE_VERSION_SCORE = 7.0
MAX_AMPLIFIERS = 3
MAX_IMPACTS = 2
MAX_MERMAID_ALTERNATIVES = 2
# Fractions of the remaining headroom (10 - entry score) each chained step closes.
AMPLIFIER_WEIGHT = 0.10
IMPACT_WEIGHT = 0.25
ALTERNATIVE_WEIGHT = 0.05
RECON_WEIGHT = 0.05


def is_entry(r: TriageResult) -> bool:
    """A finding that yields a foothold by itself."""
    if r.finding.category in ENTRY_CATEGORIES and r.score >= MIN_ENTRY_SCORE:
        return True
    # A known-exploitable version on any listener is an entry point in its own right.
    return r.score >= EXPLOITABLE_VERSION_SCORE and r.finding.category in {
        Category.OUTDATED_SOFTWARE,
        Category.OPEN_PORT,
    }


def is_impact(r: TriageResult) -> bool:
    """A finding that represents what the attacker obtains."""
    return bool(IMPACT_TAGS & set(r.finding.tags)) or r.finding.category == Category.DATABASE_EXPOSED


def _same_observation(a: TriageResult, b: TriageResult) -> bool:
    """True when two findings describe the same thing seen by different collectors."""
    fa, fb = a.finding, b.finding
    if fa.product and fa.version and fb.product and fa.version == fb.version:
        # Nmap says "Apache httpd", the Server header says "Apache": same thing.
        pa, pb = fa.product.lower(), fb.product.lower()
        if pa in pb or pb in pa:
            return True
    return fa.port == fb.port and fb.category == Category.OPEN_PORT


def build_attack_paths(
    results: list[TriageResult],
    resolver: AssetResolver | None = None,
    limit: int = 10,
) -> list[AttackPath]:
    """Return ranked attack paths (one per asset) derived from triaged findings."""
    resolver = resolver or AssetResolver()
    by_asset: dict[str, list[TriageResult]] = defaultdict(list)
    recon: list[TriageResult] = []
    for r in results:
        if r.finding.category == Category.DNS_EXPOSURE or "axfr" in r.finding.tags:
            recon.append(r)
        by_asset[resolver.canonical(r.finding.asset)].append(r)
    recon.sort(key=lambda r: -r.score)

    paths: list[AttackPath] = []
    for asset, items in by_asset.items():
        entries = sorted((r for r in items if is_entry(r)), key=lambda r: -r.score)
        if not entries:
            continue
        entry = entries[0]
        alternatives: list[TriageResult] = []
        for cand in entries[1:]:
            if not _same_observation(entry, cand) and not any(_same_observation(a, cand) for a in alternatives):
                alternatives.append(cand)
        others = [r for r in items if r is not entry and not _same_observation(entry, r)]
        amplifiers = sorted(
            (r for r in others if r.finding.category in AMPLIFIER_CATEGORIES and not is_impact(r)),
            key=lambda r: (r.finding.port != entry.finding.port, -r.score),
        )[:MAX_AMPLIFIERS]
        impacts = sorted((r for r in others if is_impact(r)), key=lambda r: -r.score)[:MAX_IMPACTS]

        hostnames = set(resolver.ip_to_hosts.get(asset, [])) | {asset}
        recon_step = next((r for r in recon if r.finding.asset in hostnames), None)

        steps = ([recon_step] if recon_step else []) + [entry] + amplifiers + impacts
        # Chained steps raise the path score but with diminishing returns so a
        # 9.5 entry with one amplifier does not tie a 7.0 entry with many.
        bonus = (
            AMPLIFIER_WEIGHT * len(amplifiers)
            + IMPACT_WEIGHT * len(impacts)
            + ALTERNATIVE_WEIGHT * min(len(alternatives), 3)
            + (RECON_WEIGHT if recon_step else 0.0)
        )
        score = entry.score + (10.0 - entry.score) * min(1.0, bonus)
        label = resolver.label(asset)
        paths.append(
            AttackPath(
                asset=label,
                steps=steps,
                narrative=_narrative(label, recon_step, entry, amplifiers, impacts, alternatives),
                score=min(10.0, round(score, 1)),
                alternatives=alternatives,
            )
        )

    paths.sort(key=lambda p: (-p.score, p.asset))
    return paths[:limit]


def _narrative(
    asset: str,
    recon: TriageResult | None,
    entry: TriageResult,
    amplifiers: list[TriageResult],
    impacts: list[TriageResult],
    alternatives: list[TriageResult],
) -> str:
    sentences: list[str] = []
    if recon:
        sentences.append(
            f"An attacker first identifies {asset} through DNS ({recon.finding.title.lower()}; "
            f"{recon.attack_technique} {recon.attack_technique_name})."
        )
    else:
        sentences.append(f"An attacker discovers {asset} by scanning (T1595 Active Scanning).")
    sentences.append(
        f"Initial access: {entry.finding.title} on {entry.finding.location} "
        f"({entry.attack_technique} {entry.attack_technique_name}, score {entry.score:.1f})."
    )
    if amplifiers:
        sentences.append("Made easier by: " + "; ".join(a.finding.title for a in amplifiers) + ".")
    if impacts:
        sentences.append("Likely outcome: " + "; ".join(i.finding.title for i in impacts) + ".")
    if alternatives:
        sentences.append(
            f"{len(alternatives)} alternative foothold(s) on the same asset: "
            + "; ".join(a.finding.title for a in alternatives[:3])
            + ("..." if len(alternatives) > 3 else "")
            + "."
        )
    return " ".join(sentences)


def to_mermaid(paths: list[AttackPath], limit: int = 5) -> str:
    """Render the top paths as a Mermaid ``flowchart LR`` with one subgraph each."""
    lines = ["flowchart LR"]
    for idx, path in enumerate(paths[:limit], start=1):
        lines.append(f'    subgraph P{idx}["Path {idx} - {_esc(path.asset)} (score {path.score:.1f})"]')
        lines.append("        direction LR")
        prev: str | None = None
        entry_node: str | None = None
        for sidx, step in enumerate(path.steps):
            node = f"P{idx}S{sidx}"
            label = f"{_esc(step.finding.title)}<br/>{_esc(step.finding.location)} - {step.score:.1f}"
            lines.append(f'        {node}["{label}"]')
            if prev:
                lines.append(f'        {prev} -->|"{_esc(step.attack_technique)}"| {node}')
            if entry_node is None and is_entry(step):
                entry_node = node
            prev = node
        # Alternative footholds join the chain at the entry point with dashed edges.
        for aidx, alt in enumerate(path.alternatives[:MAX_MERMAID_ALTERNATIVES]):
            node = f"P{idx}A{aidx}"
            label = f"alt: {_esc(alt.finding.title)}<br/>{_esc(alt.finding.location)} - {alt.score:.1f}"
            lines.append(f'        {node}["{label}"]')
            if entry_node:
                lines.append(f'        {node} -.->|"{_esc(alt.attack_technique)}"| {entry_node}')
        lines.append("    end")
    if len(lines) == 1:
        lines.append('    none["No attack paths: no entry-point findings scored >= 4.0"]')
    return "\n".join(lines)


def _esc(text: str) -> str:
    """Escape characters that break Mermaid labels."""
    return (
        text.replace('"', "#quot;")
        .replace("[", "#91;")
        .replace("]", "#93;")
        .replace("{", "#123;")
        .replace("}", "#125;")
        .replace("|", "#124;")
    )
