"""Command-line interface: ``python -m aienum run|live|check-scope``."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from aienum import __version__
from aienum.pipeline import run_live, run_pipeline
from aienum.report import RunReport
from aienum.scope import LiveScanNotAuthorizedError, OutOfScopeError, Scope

BANNER = (
    "aienum: authorized use only. Only process artifacts from, and only scan, systems "
    "you own or hold written permission to test. See SCOPE.md."
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    p = argparse.ArgumentParser(prog="aienum", description="AI-assisted enumeration and attack-surface triage.")
    p.add_argument("--version", action="version", version=f"aienum {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="triage recon artifacts (offline)")
    run.add_argument("--scope", required=True, help="scope allowlist YAML")
    run.add_argument("--nmap", help="Nmap XML (-oX) file")
    run.add_argument("--dns", help="DNS/subdomain JSON file")
    run.add_argument("--http", help="HTTP header/banner JSON file")
    run.add_argument("--tls", help="TLS scan JSON file")
    run.add_argument("--buckets", help="bucket listing JSON file")
    run.add_argument("--backend", choices=["rules", "llm"], default="rules", help="triage backend (default: rules)")
    run.add_argument("--out", default="reports", help="output directory for JSON/Markdown reports")
    run.add_argument("--no-console", action="store_true", help="suppress the console table")
    run.add_argument("--limit", type=int, default=25, help="rows in the console table")

    live = sub.add_parser("live", help="TCP connect scan of ONE in-scope host (requires allow_live: true)")
    live.add_argument("--scope", required=True, help="scope allowlist YAML")
    live.add_argument("--target", required=True, help="single IP or hostname inside the scope")
    live.add_argument("--ports", default="1-1024", help='port spec, e.g. "22,80,443" or "1-1024"')
    live.add_argument("--timeout", type=float, default=1.0, help="per-port connect timeout in seconds")
    live.add_argument("--backend", choices=["rules", "llm"], default="rules")
    live.add_argument("--out", default=None, help="optional output directory for reports")

    chk = sub.add_parser("check-scope", help="test whether targets are inside a scope file")
    chk.add_argument("--scope", required=True)
    chk.add_argument("targets", nargs="+")
    return p


def _emit(report: RunReport, out_dir: str | None, console: bool, limit: int) -> None:
    if console:
        print(report.to_console(limit=limit))
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stamp = report.generated_at.strftime("%Y%m%d-%H%M%S")
        j = report.write_json(out / f"triage-{stamp}.json")
        m = report.write_markdown(out / f"triage-{stamp}.md")
        # Stable "latest" copies for easy linking.
        report.write_json(out / "latest.json")
        report.write_markdown(out / "latest.md")
        print(f"\nReports written: {j}  {m}")


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    print(BANNER, file=sys.stderr)

    try:
        scope = Scope.from_file(args.scope)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load scope file: {exc}", file=sys.stderr)
        return 2

    try:
        if args.command == "run":
            if not any((args.nmap, args.dns, args.http, args.tls, args.buckets)):
                print("error: provide at least one artifact (--nmap/--dns/--http/--tls/--buckets)", file=sys.stderr)
                return 2
            report = run_pipeline(
                scope,
                nmap=args.nmap,
                dns=args.dns,
                http=args.http,
                tls=args.tls,
                buckets=args.buckets,
                backend=args.backend,
            )
            _emit(report, args.out, not args.no_console, args.limit)
            return 0

        if args.command == "live":
            report = run_live(scope, args.target, ports=args.ports, timeout=args.timeout, backend=args.backend)
            _emit(report, args.out, True, 50)
            return 0

        if args.command == "check-scope":
            rc = 0
            for t in args.targets:
                ok = scope.contains(t)
                rc = rc or (0 if ok else 1)
                print(f"{'IN-SCOPE ' if ok else 'REFUSED  '} {t}")
            return rc
    except (OutOfScopeError, LiveScanNotAuthorizedError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
