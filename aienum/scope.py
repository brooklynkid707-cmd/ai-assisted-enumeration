"""Scope allowlist enforcement.

Every asset that enters the pipeline - whether parsed from an artifact or
touched by the live scanner - must match the scope file. Anything else raises
``OutOfScopeError``. The live scanner additionally refuses to start unless the
scope file explicitly sets ``allow_live: true``.

Scope file format (YAML)::

    engagement: "Example Corp external assessment"
    authorized_by: "security-lead@example.com"
    allow_live: false
    targets:
      - 203.0.113.0/24      # CIDR
      - 198.51.100.10       # single host
      - example.com         # exact hostname
      - "*.example.com"     # wildcard: any subdomain of example.com
    exclude:
      - 203.0.113.250       # carve-outs win over includes
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class OutOfScopeError(PermissionError):
    """Raised when a target is not covered by the engagement scope."""


class LiveScanNotAuthorizedError(PermissionError):
    """Raised when a live scan is requested but the scope file forbids it."""


@dataclass
class Scope:
    """Parsed scope allowlist with include/exclude rules."""

    engagement: str = "unnamed engagement"
    authorized_by: str = ""
    allow_live: bool = False
    networks: list[Network] = field(default_factory=list)
    hostnames: set[str] = field(default_factory=set)
    wildcards: set[str] = field(default_factory=set)
    excluded_networks: list[Network] = field(default_factory=list)
    excluded_hostnames: set[str] = field(default_factory=set)

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        """Load a scope file from disk."""
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        """Build a scope from an already parsed mapping."""
        scope = cls(
            engagement=str(data.get("engagement", "unnamed engagement")),
            authorized_by=str(data.get("authorized_by", "")),
            allow_live=bool(data.get("allow_live", False)),
        )
        for entry in data.get("targets", []) or []:
            scope._add(str(entry), exclude=False)
        for entry in data.get("exclude", []) or []:
            scope._add(str(entry), exclude=True)
        if not scope.networks and not scope.hostnames and not scope.wildcards:
            raise ValueError("Scope file defines no targets; refusing to run with an empty scope")
        return scope

    def _add(self, entry: str, exclude: bool) -> None:
        entry = entry.strip().lower()
        if not entry:
            return
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            net = None
        if net is not None:
            (self.excluded_networks if exclude else self.networks).append(net)
        elif entry.startswith("*."):
            if exclude:
                raise ValueError("Wildcard entries are not supported in 'exclude'")
            self.wildcards.add(entry[2:])
        else:
            (self.excluded_hostnames if exclude else self.hostnames).add(entry)

    def contains(self, target: str) -> bool:
        """Return True if ``target`` (IP or hostname) is in scope."""
        target = target.strip().lower().rstrip(".")
        if not target:
            return False
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            addr = None

        if addr is not None:
            if any(addr in net for net in self.excluded_networks):
                return False
            return any(addr in net for net in self.networks)

        if target in self.excluded_hostnames:
            return False
        if target in self.hostnames:
            return True
        return any(target == base or target.endswith("." + base) for base in self.wildcards)

    def enforce(self, target: str, context: str = "") -> None:
        """Raise ``OutOfScopeError`` unless ``target`` is allowed."""
        if not self.contains(target):
            where = f" ({context})" if context else ""
            raise OutOfScopeError(
                f"Target '{target}' is not in the authorized scope{where}. "
                "Add it to the scope file only if you have written authorization."
            )

    def filter(self, targets: Iterable[str]) -> tuple[list[str], list[str]]:
        """Split targets into (in_scope, out_of_scope) lists."""
        inside: list[str] = []
        outside: list[str] = []
        for t in targets:
            (inside if self.contains(t) else outside).append(t)
        return inside, outside

    def enforce_live(self) -> None:
        """Raise unless the scope file explicitly authorizes live scanning."""
        if not self.allow_live:
            raise LiveScanNotAuthorizedError(
                "Live scanning is disabled for this scope. Set 'allow_live: true' in the "
                "scope file only when you hold written authorization to send packets to "
                "the listed targets."
            )

    def describe(self) -> str:
        """One-line human summary."""
        n = len(self.networks) + len(self.hostnames) + len(self.wildcards)
        return f"{self.engagement} ({n} target rules, live={'on' if self.allow_live else 'off'})"
