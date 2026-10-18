"""aienum - AI-assisted enumeration and attack-surface triage.

The package ingests reconnaissance artifacts (Nmap XML, DNS/subdomain JSON,
HTTP header JSON, TLS scan JSON, cloud bucket listings), normalizes them into a
single ``Finding`` schema, scores them with a deterministic rules engine (or an
optional LLM backend), chains related findings into attack paths, and renders
console / JSON / Markdown reports.

Every collector and the live scanner are gated by a scope allowlist; targets
outside the allowlist are refused before any work is done.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
