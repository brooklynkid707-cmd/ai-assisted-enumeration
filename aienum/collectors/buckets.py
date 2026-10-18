"""Cloud object-storage (S3-style) bucket listing collector.

Expected input::

    [
      {
        "name": "examplecorp-backups",
        "provider": "s3",
        "host": "examplecorp-backups.s3.amazonaws.com",
        "public_list": true,
        "public_read": true,
        "public_write": false,
        "objects": [{"key": "db/prod-dump-2026-03-01.sql.gz", "size": 48213311}]
      }
    ]

The bucket host is the asset, so cloud resources must be listed in the scope
file like any other target. Findings raised:

* anonymous listing / read / write -> cloud_storage_public
* sensitive-looking object keys    -> info_disclosure
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator

from aienum.collectors.base import BaseCollector
from aienum.models import Category, Finding

SENSITIVE_KEY_RE = re.compile(
    r"(\.sql|\.sql\.gz|\.bak|\.dump|\.env|\.pem|\.key|\.pfx|\.p12|id_rsa|password|passwd|secret|"
    r"credential|backup|\.tfstate|\.kdbx|\.ovpn)",
    re.IGNORECASE,
)


class BucketCollector(BaseCollector):
    """Parse bucket enumeration results into findings."""

    name = "buckets"

    def _collect(self, path: Path) -> Iterator[Finding]:
        data = self.load_json(path)
        buckets = data.get("buckets", data) if isinstance(data, dict) else data
        for b in buckets:
            yield from self._bucket(b)

    def _bucket(self, b: dict[str, Any]) -> Iterator[Finding]:
        name = str(b.get("name", ""))
        host = str(b.get("host") or f"{name}.s3.amazonaws.com").lower()
        if not host:
            return
        objects = b.get("objects") or []
        raw = {"name": name, "provider": b.get("provider", "s3"), "host": host, "object_count": len(objects)}
        common = dict(asset=host, source=self.name, protocol="https", service="object-storage")

        perms = [p for p in ("list", "read", "write") if b.get(f"public_{p}")]
        if perms:
            total = sum(int(o.get("size", 0)) for o in objects)
            tags = ["cloud", "bucket"] + [f"public-{p}" for p in perms]
            severity_hint = "writable" if "write" in perms else "readable"
            yield Finding(
                category=Category.CLOUD_STORAGE_PUBLIC,
                title=f"Bucket '{name}' is anonymously {severity_hint} ({'/'.join(perms)})",
                evidence=self.clip(f"{host}: {len(objects)} object(s), {total / 1_048_576:.1f} MiB visible"),
                raw=raw,
                tags=tags,
                **common,
            )

        if b.get("public_list") or b.get("public_read"):
            sensitive = [str(o.get("key", "")) for o in objects if SENSITIVE_KEY_RE.search(str(o.get("key", "")))]
            if sensitive:
                yield Finding(
                    category=Category.INFO_DISCLOSURE,
                    title=f"{len(sensitive)} sensitive-looking object(s) in public bucket '{name}'",
                    evidence=self.clip(", ".join(sensitive[:5])),
                    raw={**raw, "sensitive_keys": sensitive},
                    tags=["cloud", "bucket", "sensitive-data"],
                    **common,
                )
