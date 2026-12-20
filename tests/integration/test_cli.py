"""The ``sentinel`` CLI: ownership gate, exit codes for CI, and report formats."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
import respx

from site_sentinel.cli import EXIT_FAILED, EXIT_FINDINGS, EXIT_OK, EXIT_UNVERIFIED, CliDeps, main
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.verification import dns_txt_value, well_known_path
from tests.conftest import FakeTlsProbe, public_resolver

pytestmark = pytest.mark.integration
TOKEN = "cli-token-0123456789abcdef"


@pytest.fixture(autouse=True)
def fast_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)  # no stray .env is read
    monkeypatch.setenv("SENTINEL_REQUESTS_PER_SECOND", "1000")
    monkeypatch.setenv("SENTINEL_BURST", "100")
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.delenv("SENTINEL_VERIFICATION_TOKEN", raising=False)


def _deps(
    txt: dict[str, list[str]] | None = None, environ: dict[str, str] | None = None
) -> CliDeps:
    async def lookup(name: str) -> list[str]:
        return (txt or {}).get(name, [])

    return CliDeps(
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        tls_probe_factory=lambda _s: FakeTlsProbe(),
        dns_factory=lambda _s: StaticDnsResolver(),
        txt_lookup=lookup,
        environ=environ or {},
    )


def _run(argv: list[str], deps: CliDeps | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, deps=deps or _deps(), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def _weak_site() -> None:
    respx.get(f"https://example.com{well_known_path(TOKEN)}").respond(200, text=TOKEN)
    respx.get("https://example.com/").respond(
        200,
        headers={"Content-Type": "text/html", "Access-Control-Allow-Origin": "*"},
        text="<p>hello</p>",
    )
    respx.route(host="example.com").respond(404)


def test_verify_without_token_prints_instructions() -> None:
    code, out, _ = _run(["verify", "https://Example.com/path"])
    assert code == EXIT_OK
    assert "_sitesentinel-challenge.example.com" in out
    assert "https://example.com/.well-known/sitesentinel-" in out


@respx.mock
def test_scan_refuses_unverified_targets_and_sends_no_scan_traffic() -> None:
    respx.get(f"https://example.com{well_known_path(TOKEN)}").respond(404)
    code, out, err = _run(["scan", "https://example.com", "--token", TOKEN])
    assert code == EXIT_UNVERIFIED
    assert out == ""
    assert "ownership not verified" in err
    assert [c.request.url.path for c in respx.calls] == [well_known_path(TOKEN)]

    code, _, err = _run(["scan", "https://example.com"])
    assert code == EXIT_UNVERIFIED
    assert "no token" in err


def test_dns_proof_and_verify_command() -> None:
    deps = _deps(txt={"_sitesentinel-challenge.example.com": [dns_txt_value(TOKEN)]})
    code, out, _ = _run(
        ["verify", "https://example.com", "--token", TOKEN, "--method", "dns_txt"], deps
    )
    assert code == EXIT_OK
    assert out.startswith("verified (dns_txt)")
    code, _, err = _run(
        ["verify", "https://example.com", "--token", "other", "--method", "dns_txt"], deps
    )
    assert code == EXIT_UNVERIFIED
    assert "not verified" in err


@respx.mock
def test_scan_exit_codes_follow_the_threshold(tmp_path: Path) -> None:
    _weak_site()
    base = ["scan", "https://example.com", "--checks", "headers.csp,cors.policy"]
    code, out, err = _run([*base, "--token", TOKEN, "--fail-on", "medium"])
    assert code == EXIT_FINDINGS
    assert "headers.csp" in out
    assert "failing: found medium" in err

    code, _, _ = _run([*base, "--token", TOKEN, "--fail-on", "high"])
    assert code == EXIT_OK
    env_deps = _deps(environ={"SENTINEL_VERIFICATION_TOKEN": TOKEN})
    code, _, _ = _run([*base, "--fail-on", "none"], env_deps)
    assert code == EXIT_OK

    sarif_path = tmp_path / "out.sarif"
    code, out, err = _run([*base, "--token", TOKEN, "--format", "sarif", "-o", str(sarif_path)])
    assert code == EXIT_OK
    assert out == ""
    sarif = json.loads(sarif_path.read_text())
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"headers.csp", "cors.policy"}

    code, out, _ = _run([*base, "--token", TOKEN, "--format", "json"])
    assert json.loads(out)["target"] == "https://example.com"
    code, out, _ = _run([*base, "--token", TOKEN, "--format", "html"])
    assert out.startswith("<!doctype html>")


@respx.mock
def test_full_default_scan_runs_every_check() -> None:
    _weak_site()
    code, out, err = _run(["scan", "https://example.com", "--token", TOKEN, "--format", "json"])
    report = json.loads(out)
    assert len(report["checks_run"]) >= 27
    assert report["check_errors"] == {}
    assert code in {EXIT_OK, EXIT_FINDINGS}
    assert "requests" in err


@respx.mock
def test_local_dev_targets_need_allow_private() -> None:
    respx.get("http://localhost:8080/").respond(200, headers={"Content-Type": "text/html"})
    respx.route(host="localhost").respond(404)
    code, _, err = _run(["scan", "http://localhost:8080", "--checks", "headers.csp"])
    assert code == EXIT_UNVERIFIED
    code, _, err = _run(
        [
            "scan",
            "http://localhost:8080",
            "--allow-private",
            "--checks",
            "headers.csp",
            "--fail-on",
            "none",
        ]
    )
    assert code == EXIT_OK
    assert "ownership verified (local_dev)" in err


@pytest.mark.parametrize(
    ("argv", "code", "message"),
    [
        (["scan", "ftp://example.com"], 2, "only http and https"),
        (["scan", "https://example.com", "--fail-on", "severe"], 2, "unknown severity"),
        (["frobnicate"], 2, ""),
    ],
)
def test_usage_errors(
    argv: list[str], code: int, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    result, _, err = _run(argv)
    assert result == code
    assert message in err + capsys.readouterr().err


@respx.mock
def test_unknown_check_ids_are_rejected() -> None:
    respx.get(f"https://example.com{well_known_path(TOKEN)}").respond(200, text=TOKEN)
    code, _, err = _run(["scan", "https://example.com", "--token", TOKEN, "--checks", "nope.x"])
    assert code == 2
    assert "unknown check id" in err


def test_checks_listing_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(["checks"])
    assert code == EXIT_OK
    assert "cors.policy" in out
    assert out.count("\n") >= 27
    assert main(["--version"]) == 0
    assert "sentinel 0.1.0" in capsys.readouterr().out


def test_db_upgrade_command_runs_through_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the sub-command used to fail with "asyncio.run() cannot be called from a
    running event loop" because it was dispatched from inside the CLI's own loop."""
    db = tmp_path / "upgrade.db"
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite+aiosqlite:///{db}")
    err = io.StringIO()
    assert main(["db", "upgrade"], stderr=err) == EXIT_OK
    assert "latest migration" in err.getvalue()
    assert db.exists()


def test_user_create(monkeypatch: pytest.MonkeyPatch) -> None:
    from site_sentinel.cli import _db_upgrade  # noqa: PLC0415

    assert _db_upgrade(io.StringIO()) == EXIT_OK
    deps = _deps(environ={"SENTINEL_NEW_USER_PASSWORD": "a long enough password"})
    code, _, err = _run(["user", "create", "--email", "Admin@Example.com"], deps)
    assert code == EXIT_OK
    assert "created user admin@example.com" in err
    code, _, err = _run(["user", "create", "--email", "admin@example.com"], deps)
    assert code == EXIT_USAGE_OR_FAILED
    assert "admin@example.com" in err


EXIT_USAGE_OR_FAILED = 2  # DuplicateUserError is a ValueError: reported as a usage error


@respx.mock
def test_network_failure_is_exit_4(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(_s: object) -> PoliteClient:
        raise OSError("network stack unavailable")

    deps = _deps()
    deps.client_factory = broken
    code, _, err = _run(["scan", "https://example.com", "--token", TOKEN], deps)
    assert code == EXIT_FAILED
    assert "OSError" in err
