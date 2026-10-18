"""Live collector against local listeners on 127.0.0.1 (no external traffic)."""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator

import pytest

from aienum.collectors.live import LiveCollector, parse_ports
from aienum.models import Category
from aienum.pipeline import run_live
from aienum.scope import Scope


class Listener:
    """Tiny TCP server that sends a fixed banner (or answers an HTTP HEAD)."""

    def __init__(self, banner: bytes = b"", http: bool = False, port: int = 0) -> None:
        self.banner = banner
        self.http = http
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            with conn:
                try:
                    if self.http:
                        conn.settimeout(1.0)
                        conn.recv(1024)
                        conn.sendall(b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Length: 0\r\n\r\n")
                    elif self.banner:
                        conn.sendall(self.banner)
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=2)
        self.sock.close()


@pytest.fixture
def listeners() -> Iterator[dict[str, Listener]]:
    ls = {
        "ssh": Listener(b"SSH-2.0-OpenSSH_7.4\r\n"),
        "http": Listener(http=True),
        "silent": Listener(),
    }
    # An HTTP listener on a well-known web port so the HEAD probe is exercised.
    for port in (8081, 8888, 8008):
        try:
            ls["http_known"] = Listener(http=True, port=port)
            break
        except OSError:
            continue
    yield ls
    for l in ls.values():
        l.close()


def test_parse_ports() -> None:
    assert parse_ports("22,80,1000-1003") == [22, 80, 1000, 1001, 1002, 1003]
    assert parse_ports("5-3") == [3, 4, 5]
    with pytest.raises(ValueError):
        parse_ports("0")
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_live_scan_finds_open_ports_and_grabs_banners(lab_scope: Scope, listeners: dict[str, Listener]) -> None:
    # Pick a port that is almost certainly closed to prove closed ports are skipped.
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()

    ports = [l.port for l in listeners.values()] + [closed_port]
    collector = LiveCollector(lab_scope, target="127.0.0.1", ports=ports, timeout=1.0)
    findings = collector.scan()
    by_port = {f.port: f for f in findings if f.title.startswith("Open")}

    assert closed_port not in by_port
    assert set(by_port) == {l.port for l in listeners.values()}

    ssh = by_port[listeners["ssh"].port]
    assert ssh.service == "ssh" and ssh.category == Category.REMOTE_ACCESS
    assert (ssh.product, ssh.version) == ("OpenSSH", "7.4")
    assert "SSH-2.0-OpenSSH_7.4" in ssh.evidence

    http = by_port[listeners["http"].port]
    # Non-standard port: HEAD request only goes to known HTTP ports, so the
    # silent-then-closed behaviour yields a generic open-port finding.
    assert http.category == Category.OPEN_PORT

    silent = by_port[listeners["silent"].port]
    assert "no banner" in silent.evidence

    if "http_known" in listeners:
        web = by_port[listeners["http_known"].port]
        assert web.service == "http" and "Apache/2.4.49" in web.evidence
        assert (web.product, web.version) == ("Apache", "2.4.49")

    version_findings = [f for f in findings if f.category == Category.OUTDATED_SOFTWARE]
    assert any(f.port == listeners["ssh"].port for f in version_findings)
    assert collector.stats.findings == len(findings)


def test_live_pipeline_scores_banner(lab_scope: Scope, listeners: dict[str, Listener]) -> None:
    report = run_live(lab_scope, "127.0.0.1", ports=str(listeners["ssh"].port), timeout=1.0)
    top = report.results[0]
    assert top.finding.port == listeners["ssh"].port
    assert top.score >= 8.0  # OpenSSH 7.4 -> notable (CVE-2018-15473)
    assert "OpenSSH 7.4" in top.rationale
    assert report.backend == "rules"


def test_live_refuses_without_authorization(listeners: dict[str, Listener]) -> None:
    no_live = Scope.from_dict({"targets": ["127.0.0.1"], "allow_live": False})
    with pytest.raises(PermissionError):
        run_live(no_live, "127.0.0.1", ports=str(listeners["ssh"].port))
    other_scope = Scope.from_dict({"targets": ["10.0.0.0/8"], "allow_live": True})
    with pytest.raises(PermissionError):
        run_live(other_scope, "127.0.0.1", ports=str(listeners["ssh"].port))
