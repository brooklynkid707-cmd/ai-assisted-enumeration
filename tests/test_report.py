"""Report rendering and the CLI end to end."""

from __future__ import annotations

import json
from pathlib import Path

from aienum.cli import main
from aienum.pipeline import run_pipeline
from aienum.scope import Scope


def test_json_and_markdown_reports(samples: Path, scope: Scope, tmp_path: Path) -> None:
    rep = run_pipeline(
        scope,
        nmap=samples / "nmap.xml",
        dns=samples / "dns.json",
        http=samples / "http.json",
        tls=samples / "tls.json",
        buckets=samples / "buckets.json",
    )
    j = rep.write_json(tmp_path / "r.json")
    data = json.loads(j.read_text(encoding="utf-8"))
    assert data["summary"]["findings"] == len(rep.results)
    assert data["summary"]["severity"]["critical"] >= 1
    assert {c["collector"] for c in data["collectors"]} == {"nmap", "dns", "http", "tls", "buckets"}
    assert all("rationale" in f and "attack_technique" in f for f in data["findings"])
    assert data["attack_paths"][0]["steps"]

    md = rep.to_markdown()
    for heading in ("## 1. Executive summary", "## 2. Top risks", "## 3. Attack paths", "## 4. Remediation plan"):
        assert heading in md
    assert "```mermaid" in md
    assert "198.51.100.5" in md  # dropped asset is reported in coverage section

    console = rep.to_console(limit=5)
    assert "SCORE" in console and "Top attack paths" in console


def test_cli_run_end_to_end(samples: Path, tmp_path: Path, capsys) -> None:
    out = tmp_path / "reports"
    rc = main(
        [
            "run",
            "--scope", str(samples / "scope.yaml"),
            "--nmap", str(samples / "nmap.xml"),
            "--dns", str(samples / "dns.json"),
            "--http", str(samples / "http.json"),
            "--tls", str(samples / "tls.json"),
            "--buckets", str(samples / "buckets.json"),
            "--out", str(out),
        ]
    )
    assert rc == 0
    assert (out / "latest.json").exists() and (out / "latest.md").exists()
    captured = capsys.readouterr()
    assert "critical=" in captured.out
    assert "authorized use only" in captured.err


def test_cli_requires_an_artifact(samples: Path) -> None:
    assert main(["run", "--scope", str(samples / "scope.yaml")]) == 2


def test_cli_bad_scope_file(tmp_path: Path) -> None:
    assert main(["run", "--scope", str(tmp_path / "missing.yaml"), "--nmap", "x"]) == 2
