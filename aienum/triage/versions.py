"""Version comparison and the curated version knowledge base."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_SEGMENT_RE = re.compile(r"(\d+|[a-z]+)")
# A usable version starts with digits and contains no wildcard/range markers.
_PRECISE_VERSION_RE = re.compile(r"^\d+(?:\.\d+)*[a-z0-9.\-_+]*$", re.IGNORECASE)


PRE_RELEASE = {"alpha", "beta", "rc", "pre", "dev", "snapshot"}


def _tokens(version: str) -> list[tuple[int, int | str]]:
    """Split a version into comparable tokens.

    Rank 0: pre-release markers (``rc1`` < final), rank 1: numbers, rank 2:
    plain letter suffixes (``1.3.5b`` > ``1.3.5``, as ProFTPD/OpenSSL use them).
    """
    out: list[tuple[int, int | str]] = []
    for tok in _SEGMENT_RE.findall(version.lower()):
        if tok.isdigit():
            out.append((1, int(tok)))
        elif tok in PRE_RELEASE:
            out.append((0, tok))
        else:
            out.append((2, tok))
    return out


def compare_versions(a: str, b: str) -> int:
    """Return -1, 0 or 1 comparing dotted version strings segment by segment.

    Missing trailing segments are treated as zero, so ``"7.4" == "7.4.0"``.
    """
    ta, tb = _tokens(a), _tokens(b)
    n = max(len(ta), len(tb))
    ta += [(1, 0)] * (n - len(ta))
    tb += [(1, 0)] * (n - len(tb))
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if x[0] != y[0]:  # different token kinds: compare by rank
            return -1 if x[0] < y[0] else 1
        return -1 if x[1] < y[1] else 1  # type: ignore[operator]
    return 0


@dataclass
class VersionVerdict:
    """Outcome of checking a product/version against the knowledge base."""

    product: str
    version: str
    status: str  # "current" | "outdated" | "eol" | "notable"
    detail: str
    cve: str | None = None


class VersionKB:
    """Curated minimum-safe / end-of-life / notable-issue table."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DATA_DIR / "version_kb.yaml"
        with open(self.path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        self.products: list[dict[str, Any]] = data.get("products", [])

    def lookup(self, product: str | None, version: str | None) -> VersionVerdict | None:
        """Return a verdict, or ``None`` if the product is unknown or unversioned."""
        if not product or not version or not _PRECISE_VERSION_RE.match(version.strip()):
            # Fuzzy fingerprints such as "3.X - 4.X" are not precise enough to
            # compare; flagging them would be a guess, so stay silent.
            return None
        p = product.lower()
        entry = next(
            (e for e in self.products if any(alias in p for alias in e.get("aliases", []))),
            None,
        )
        if entry is None:
            return None
        name = entry["name"]

        for issue in entry.get("notable", []) or []:
            lo_ok = "above" not in issue or compare_versions(version, str(issue["above"])) >= 0
            hi_ok = "below" not in issue or compare_versions(version, str(issue["below"])) < 0
            if lo_ok and hi_ok:
                return VersionVerdict(
                    product=name,
                    version=version,
                    status="notable",
                    detail=f"{name} {version}: {issue.get('summary', 'known issue')}",
                    cve=str(issue.get("cve")) if issue.get("cve") else None,
                )
        if "eol_below" in entry and compare_versions(version, str(entry["eol_below"])) < 0:
            return VersionVerdict(name, version, "eol", f"{name} {version} is end-of-life (< {entry['eol_below']})")
        if "min_safe" in entry and compare_versions(version, str(entry["min_safe"])) < 0:
            return VersionVerdict(name, version, "outdated", f"{name} {version} is below {entry['min_safe']}")
        return VersionVerdict(name, version, "current", f"{name} {version} is current")
