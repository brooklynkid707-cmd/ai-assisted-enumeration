"""Scope enforcement: the control that makes the tool safe to run."""

from __future__ import annotations

import pytest

from aienum.collectors.live import LiveCollector
from aienum.scope import LiveScanNotAuthorizedError, OutOfScopeError, Scope


def test_cidr_hostname_and_wildcard_matching(scope: Scope) -> None:
    assert scope.contains("203.0.113.10")
    assert scope.contains("203.0.113.254")
    assert scope.contains("example.com")
    assert scope.contains("dev.example.com")
    assert scope.contains("deep.sub.example.com")
    assert scope.contains("EXAMPLE.COM.")  # case and trailing dot normalised


def test_out_of_scope_targets_refused(scope: Scope) -> None:
    assert not scope.contains("198.51.100.5")
    assert not scope.contains("portal.partner-example.net")
    assert not scope.contains("notexample.com")  # must not suffix-match "example.com"
    assert not scope.contains("example.com.evil.net")
    with pytest.raises(OutOfScopeError):
        scope.enforce("198.51.100.5")


def test_exclude_wins_over_include(scope: Scope) -> None:
    assert not scope.contains("203.0.113.250")


def test_empty_scope_is_rejected() -> None:
    with pytest.raises(ValueError):
        Scope.from_dict({"targets": []})


def test_wildcard_in_exclude_rejected() -> None:
    with pytest.raises(ValueError):
        Scope.from_dict({"targets": ["example.com"], "exclude": ["*.example.com"]})


def test_filter_splits_targets(scope: Scope) -> None:
    inside, outside = scope.filter(["203.0.113.1", "10.0.0.1", "www.example.com"])
    assert inside == ["203.0.113.1", "www.example.com"]
    assert outside == ["10.0.0.1"]


def test_live_scan_refused_when_allow_live_false(scope: Scope) -> None:
    # Target is inside the CIDR, but the scope does not permit live traffic.
    with pytest.raises(LiveScanNotAuthorizedError):
        LiveCollector(scope, target="203.0.113.10", ports=[80])


def test_live_scan_refused_for_out_of_scope_target(lab_scope: Scope) -> None:
    # allow_live is true, but 203.0.113.10 is not in this lab scope.
    with pytest.raises(OutOfScopeError):
        LiveCollector(lab_scope, target="203.0.113.10", ports=[80])


def test_cli_check_scope_exit_codes(samples, capsys) -> None:
    from aienum.cli import main

    assert main(["check-scope", "--scope", str(samples / "scope.yaml"), "203.0.113.10"]) == 0
    assert main(["check-scope", "--scope", str(samples / "scope.yaml"), "198.51.100.5"]) == 1
    out = capsys.readouterr().out
    assert "IN-SCOPE" in out and "REFUSED" in out


def test_cli_live_refused_out_of_scope(tmp_path, samples) -> None:
    from aienum.cli import main

    rc = main(["live", "--scope", str(samples / "scope.yaml"), "--target", "198.51.100.5", "--ports", "80"])
    assert rc == 3
