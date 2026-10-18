"""Shared fixtures: scope objects and generated sample artifacts."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import generate_sample_data as gen  # noqa: E402

from aienum.scope import Scope  # noqa: E402


@pytest.fixture(scope="session")
def samples(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Generate the synthetic dataset into a temp dir (keeps tests hermetic)."""
    out = tmp_path_factory.mktemp("samples")
    (out / "nmap.xml").write_text(gen.nmap_xml(), encoding="utf-8")
    import json

    (out / "dns.json").write_text(json.dumps(gen.dns_json()), encoding="utf-8")
    (out / "http.json").write_text(json.dumps(gen.http_json()), encoding="utf-8")
    (out / "tls.json").write_text(json.dumps(gen.tls_json()), encoding="utf-8")
    (out / "buckets.json").write_text(json.dumps(gen.buckets_json()), encoding="utf-8")
    (out / "scope.yaml").write_text(gen.scope_yaml(), encoding="utf-8")
    return out


@pytest.fixture
def scope(samples: Path) -> Scope:
    """The engagement scope used by the sample dataset."""
    return Scope.from_file(samples / "scope.yaml")


@pytest.fixture
def lab_scope() -> Scope:
    """A scope that allows live scanning of loopback only."""
    return Scope.from_dict({"engagement": "lab", "allow_live": True, "targets": ["127.0.0.1"]})
