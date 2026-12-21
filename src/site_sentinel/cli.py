"""``sentinel`` command line: ownership-verified scans for CI, plus worker and admin commands.

Exit codes (stable, for CI):

* 0 - scan finished and no finding reached ``--fail-on``
* 1 - at least one finding at or above ``--fail-on``
* 2 - usage error (bad arguments)
* 3 - ownership of the target is not proven; nothing was scanned
* 4 - the scan or command failed (network, configuration, ...)

The CLI is stateless: ``sentinel verify <url>`` prints a fresh token and where to publish
it; later runs pass the same token (``--token`` or ``SENTINEL_VERIFICATION_TOKEN``) and the
proof is re-checked before every scan.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import signal
import sys
import threading
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from pydantic import ValidationError

from site_sentinel import __version__
from site_sentinel.checks import default_registry
from site_sentinel.config import Settings
from site_sentinel.domain import Severity, VerificationMethod
from site_sentinel.engine.dns import DnspythonResolver, DnsResolver
from site_sentinel.engine.execute import run_scan
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.tls import SocketTlsProbe, TlsProbe
from site_sentinel.reporting import ScanReport, to_html, to_json, to_sarif, to_table
from site_sentinel.urls import InvalidTargetURLError, normalize_target_url
from site_sentinel.verification.service import (
    OwnershipVerifier,
    TxtLookup,
    VerificationResult,
    dns_record_name,
    dns_txt_value,
    dnspython_txt_lookup,
    generate_token,
    is_local_dev_host,
    well_known_path,
)

__all__ = ["EXIT_FAILED", "EXIT_FINDINGS", "EXIT_OK", "EXIT_UNVERIFIED", "CliDeps", "main"]

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNVERIFIED, EXIT_FAILED = 0, 1, 2, 3, 4
TOKEN_ENV = "SENTINEL_VERIFICATION_TOKEN"  # noqa: S105 - variable name, not a secret
PASSWORD_ENV = "SENTINEL_NEW_USER_PASSWORD"  # noqa: S105 - the variable's name, not a secret


@dataclass
class CliDeps:
    """Injectable collaborators (tests swap in fakes; no real network in the test suite)."""

    client_factory: Callable[[Settings], PoliteClient] = PoliteClient
    tls_probe_factory: Callable[[Settings], TlsProbe] = field(
        default=lambda s: SocketTlsProbe(
            timeout=s.request_timeout_seconds, allow_private=s.allow_private_targets
        )
    )
    dns_factory: Callable[[Settings], DnsResolver] = field(default=lambda _s: DnspythonResolver())
    txt_lookup: TxtLookup = dnspython_txt_lookup
    environ: dict[str, str] = field(default_factory=lambda: dict(os.environ))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="SiteSentinel: passive security scans of web sites you have proven you own.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    methods = [m.value for m in VerificationMethod]
    scan = sub.add_parser("scan", help="verify ownership, then scan a site")
    scan.add_argument("url")
    scan.add_argument("--token", help=f"ownership token (default: ${TOKEN_ENV})")
    scan.add_argument("--method", choices=methods, help="proof to check (default: file, then DNS)")
    scan.add_argument(
        "--format",
        dest="output_format",
        choices=["table", "json", "sarif", "html"],
        default="table",
    )
    scan.add_argument("--output", "-o", type=Path, help="write the report here instead of stdout")
    scan.add_argument(
        "--fail-on",
        default="high",
        help="exit 1 when a finding is at least this severe: info|low|medium|high|critical|none",
    )
    scan.add_argument("--checks", help="comma-separated check ids (default: all)")
    scan.add_argument("--max-pages", type=int, help="crawler page limit")
    scan.add_argument(
        "--allow-private",
        action="store_true",
        help="allow localhost/private targets (development only; refused in production)",
    )

    verify = sub.add_parser("verify", help="print a token and instructions, or check a proof")
    verify.add_argument("url")
    verify.add_argument("--token", help=f"token to check (default: ${TOKEN_ENV})")
    verify.add_argument("--method", choices=methods)
    verify.add_argument("--allow-private", action="store_true")

    sub.add_parser("checks", help="list the built-in checks")

    worker = sub.add_parser("worker", help="run the background scan worker and scheduler")
    worker.add_argument("--once", action="store_true", help="process at most one scan and exit")

    user = sub.add_parser("user", help="manage dashboard/API users")
    user_sub = user.add_subparsers(dest="user_command", required=True)
    create = user_sub.add_parser(
        "create", help=f"create a user (password: ${PASSWORD_ENV} or prompt)"
    )
    create.add_argument("--email", required=True)

    demo = sub.add_parser("demo", help="demo helpers (deliberately weak target, database seed)")
    demo_sub = demo.add_subparsers(dest="demo_command", required=True)
    target = demo_sub.add_parser("target", help="serve the deliberately weak demo target")
    target.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    target.add_argument("--port", type=int, default=8080)
    seed = demo_sub.add_parser(
        "seed", help=f"create the demo user, project and target (password: ${PASSWORD_ENV})"
    )
    seed.add_argument("--email", default="demo@example.com")
    seed.add_argument("--target-url", default="http://demo-target:8080")

    db = sub.add_parser("db", help="database migrations")
    db_sub = db.add_subparsers(dest="db_command", required=True)
    db_sub.add_parser("upgrade", help="apply all Alembic migrations")
    return parser


def _settings(args: argparse.Namespace) -> Settings:
    overrides: dict[str, object] = {}
    if getattr(args, "allow_private", False):
        overrides["allow_private_targets"] = True
    if getattr(args, "max_pages", None):
        overrides["crawl_max_pages"] = args.max_pages
    return Settings(**overrides)  # type: ignore[arg-type]


def _token(args: argparse.Namespace, deps: CliDeps) -> str | None:
    token: str | None = args.token or deps.environ.get(TOKEN_ENV)
    return token.strip() if token else None


@dataclass(frozen=True, slots=True)
class _ProofRequest:
    base_url: str
    hostname: str
    token: str | None
    method: VerificationMethod | None


async def _prove(settings: Settings, deps: CliDeps, request: _ProofRequest) -> VerificationResult:
    base_url, hostname, token, method = (
        request.base_url,
        request.hostname,
        request.token,
        request.method,
    )
    if method is None:
        local = settings.allow_private_targets and is_local_dev_host(hostname) and token is None
        methods = (
            [VerificationMethod.LOCAL_DEV]
            if local
            else [VerificationMethod.WELL_KNOWN_FILE, VerificationMethod.DNS_TXT]
        )
    else:
        methods = [method]
    last = VerificationResult(ok=False, method=methods[0], detail="no proof checked")
    async with deps.client_factory(settings) as client:
        verifier = OwnershipVerifier(settings, client, txt_lookup=deps.txt_lookup)
        for candidate in methods:
            if candidate is not VerificationMethod.LOCAL_DEV and token is None:
                return VerificationResult(
                    ok=False, method=candidate, detail=f"no token: pass --token or set {TOKEN_ENV}"
                )
            last = await verifier.verify(
                candidate, base_url=base_url, hostname=hostname, token=token or ""
            )
            if last.ok:
                return last
    return last


def _render(report: ScanReport, output_format: str) -> str:
    if output_format == "json":
        return json.dumps(to_json(report), indent=2, sort_keys=True) + "\n"
    if output_format == "sarif":
        return json.dumps(to_sarif(report), indent=2) + "\n"
    if output_format == "html":
        return to_html(report)
    return to_table(report)


async def _scan(args: argparse.Namespace, deps: CliDeps, out: TextIO, err: TextIO) -> int:
    threshold = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
    settings = _settings(args)
    base_url, hostname = normalize_target_url(args.url)
    only = [c.strip() for c in args.checks.split(",") if c.strip()] if args.checks else None
    if only:
        unknown = [c for c in only if c not in default_registry]
        if unknown:
            err.write(f"error: unknown check id(s): {', '.join(unknown)}\n")
            return EXIT_USAGE
    method = VerificationMethod(args.method) if args.method else None
    request = _ProofRequest(base_url, hostname, _token(args, deps), method)
    proof = await _prove(settings, deps, request)
    if not proof.ok:
        err.write(f"ownership not verified for {base_url}: {proof.detail}\n")
        err.write(f"run `sentinel verify {base_url}` to get a token and instructions\n")
        return EXIT_UNVERIFIED
    err.write(f"ownership verified ({proof.method.value}): {proof.detail}\n")
    async with deps.client_factory(settings) as client:
        outcome = await run_scan(
            base_url,
            settings,
            client=client,
            tls_probe=deps.tls_probe_factory(settings),
            dns=deps.dns_factory(settings),
            registry=default_registry,
            only=only,
        )
    report = ScanReport.from_outcome(outcome)
    rendered = _render(report, args.output_format)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        err.write(f"report written to {args.output}\n")
    else:
        out.write(rendered)
    worst = report.worst()
    err.write(
        f"grade {report.grade} ({report.score}/100), {len(report.findings)} findings, "
        f"{outcome.request_count} requests\n"
    )
    if threshold is not None and worst is not None and worst >= threshold:
        err.write(f"failing: found {worst.value} >= --fail-on {threshold.value}\n")
        return EXIT_FINDINGS
    return EXIT_OK


async def _verify(args: argparse.Namespace, deps: CliDeps, out: TextIO, err: TextIO) -> int:
    settings = _settings(args)
    base_url, hostname = normalize_target_url(args.url)
    token = _token(args, deps)
    method = VerificationMethod(args.method) if args.method else None
    local = method is VerificationMethod.LOCAL_DEV
    if token is None and not local:
        fresh = generate_token(settings.verification_token_bytes)
        out.write(
            f"Ownership token for {base_url}:\n\n  {fresh}\n\n"
            "Publish ONE of these proofs, then run "
            f"`sentinel scan {base_url} --token <token>` (or set {TOKEN_ENV}):\n\n"
            f'  DNS:  TXT record {dns_record_name(hostname)} = "{dns_txt_value(fresh)}"\n'
            f"  File: {base_url}{well_known_path(fresh)} containing only the token\n"
        )
        return EXIT_OK
    proof = await _prove(settings, deps, _ProofRequest(base_url, hostname, token, method))
    stream = out if proof.ok else err
    stream.write(
        f"{'verified' if proof.ok else 'not verified'} ({proof.method.value}): {proof.detail}\n"
    )
    return EXIT_OK if proof.ok else EXIT_UNVERIFIED


def _checks(out: TextIO) -> int:
    out.writelines(
        f"{check.id:<34} {check.category.value:<14} {check.name}\n"
        for check in default_registry.all()
    )
    return EXIT_OK


async def _worker(args: argparse.Namespace, err: TextIO) -> int:  # pragma: no cover - long-running
    from site_sentinel.db.session import create_engine, create_session_factory  # noqa: PLC0415
    from site_sentinel.notify import Notifier  # noqa: PLC0415
    from site_sentinel.scanning import ScanService  # noqa: PLC0415
    from site_sentinel.worker import Worker  # noqa: PLC0415

    settings = Settings()
    engine = create_engine(settings.database_url)
    sessions = create_session_factory(engine)
    service = ScanService(sessions, settings, on_complete=Notifier(sessions, settings))
    worker = Worker(sessions, settings, service)
    try:
        if args.once:
            stats = await worker.run_once()
            err.write(f"executed {stats.executed} scan(s), scheduled {stats.scheduled}\n")
            return EXIT_OK
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        await worker.run_forever(stop)
    finally:
        await engine.dispose()
    return EXIT_OK


async def _create_user(args: argparse.Namespace, deps: CliDeps, err: TextIO) -> int:
    from site_sentinel.auth.service import AuthService  # noqa: PLC0415
    from site_sentinel.db.session import create_engine, create_session_factory  # noqa: PLC0415

    password = deps.environ.get(PASSWORD_ENV) or getpass.getpass("Password (12+ characters): ")
    settings = Settings()
    engine = create_engine(settings.database_url)
    try:
        async with create_session_factory(engine)() as session, session.begin():
            user = await AuthService(session, settings).create_user(args.email, password)
            err.write(f"created user {user.email} (id {user.id})\n")
    finally:
        await engine.dispose()
    return EXIT_OK


def _demo_target(args: argparse.Namespace, err: TextIO) -> int:  # pragma: no cover - serves forever
    from site_sentinel.demo.target import make_server  # noqa: PLC0415

    server = make_server(args.host, args.port)
    err.write(f"weak demo target on http://{args.host}:{args.port} - never expose it publicly\n")
    # shutdown() blocks until serve_forever() returns, so it must not run on this thread.
    signal.signal(
        signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start()
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return EXIT_OK


async def _demo_seed(args: argparse.Namespace, deps: CliDeps, out: TextIO, err: TextIO) -> int:
    from site_sentinel.db.session import create_engine, create_session_factory  # noqa: PLC0415
    from site_sentinel.demo.seed import seed_demo  # noqa: PLC0415
    from site_sentinel.demo.target import DEMO_TOKEN  # noqa: PLC0415

    password = deps.environ.get(PASSWORD_ENV) or getpass.getpass("Demo password (12+ characters): ")
    settings = Settings()
    if settings.is_production:
        err.write("error: the demo seed refuses to run in production\n")
        return EXIT_USAGE
    engine = create_engine(settings.database_url)
    try:
        async with deps.client_factory(settings) as client:
            result = await seed_demo(
                create_session_factory(engine),
                settings,
                email=args.email,
                password=password,
                target_url=args.target_url,
                token=DEMO_TOKEN,
                verifier=OwnershipVerifier(settings, client, txt_lookup=deps.txt_lookup),
            )
    finally:
        await engine.dispose()
    created = "created" if result.user_created else "already existed"
    out.write(
        f"user {result.user_email} {created}; project {result.project_id}; "
        f"target {result.target_url} - {result.detail}\n"
    )
    return EXIT_OK if result.verified else EXIT_UNVERIFIED


def _db_upgrade(err: TextIO) -> int:
    from alembic import command  # noqa: PLC0415
    from alembic.config import Config  # noqa: PLC0415

    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent / "db" / "migrations"))
    config.set_main_option("sqlalchemy.url", Settings().database_url)
    command.upgrade(config, "head")
    err.write("database is at the latest migration\n")
    return EXIT_OK


async def _dispatch(args: argparse.Namespace, deps: CliDeps, out: TextIO, err: TextIO) -> int:
    handlers: dict[str, Callable[[], Awaitable[int]]] = {
        "scan": lambda: _scan(args, deps, out, err),
        "verify": lambda: _verify(args, deps, out, err),
        "worker": lambda: _worker(args, err),
        "user": lambda: _create_user(args, deps, err),
        "demo": lambda: _demo(args, deps, out, err),
    }
    if args.command == "checks":
        return _checks(out)
    handler = handlers.get(args.command)
    if handler is not None:
        return await handler()
    # Alembic's env.py starts its own event loop, so it must run off this one.
    return await asyncio.to_thread(_db_upgrade, err)


async def _demo(args: argparse.Namespace, deps: CliDeps, out: TextIO, err: TextIO) -> int:
    if args.demo_command == "target":
        return _demo_target(args, err)
    return await _demo_seed(args, deps, out, err)


def main(
    argv: Sequence[str] | None = None,
    *,
    deps: CliDeps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out, err = stdout or sys.stdout, stderr or sys.stderr
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        return asyncio.run(_dispatch(args, deps or CliDeps(), out, err))
    except (InvalidTargetURLError, ValidationError, ValueError) as exc:
        err.write(f"error: {exc}\n")
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 - CLI boundary: report, never print a traceback
        err.write(f"error: {type(exc).__name__}: {exc}\n")
        return EXIT_FAILED


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
