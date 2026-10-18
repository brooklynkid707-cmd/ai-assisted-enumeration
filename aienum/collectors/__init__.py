"""Collectors turn raw recon artifacts into normalized ``Finding`` objects.

Each collector is a subclass of :class:`BaseCollector`. Collectors never emit a
finding for an asset outside the scope; out-of-scope assets are counted and
reported so the operator can see what was dropped.
"""

from aienum.collectors.base import BaseCollector, CollectorStats
from aienum.collectors.buckets import BucketCollector
from aienum.collectors.dns import DnsCollector
from aienum.collectors.http import HttpCollector
from aienum.collectors.live import LiveCollector
from aienum.collectors.nmap import NmapCollector
from aienum.collectors.tls import TlsCollector

__all__ = [
    "BaseCollector",
    "CollectorStats",
    "BucketCollector",
    "DnsCollector",
    "HttpCollector",
    "LiveCollector",
    "NmapCollector",
    "TlsCollector",
]
