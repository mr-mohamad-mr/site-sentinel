"""Static anchor: no known-blocking call may appear inside an ``async def`` in the package.

The scanner runs every check on one event loop; a single blocking call would stall all
checks and break the rate limiter's timing. Adapted from the blocking-io-guard practice.
"""

from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "site_sentinel"

BLOCKING_CALLS = {
    "time.sleep",
    "socket.create_connection",
    "socket.getaddrinfo",
    "ssl.wrap_socket",
    "subprocess.run",
    "subprocess.check_output",
    "urllib.request.urlopen",
    "requests.get",
    "requests.post",
    "httpx.get",
    "httpx.Client",
    "dns.resolver.resolve",
    "open",
    # Stage 2: CPU-heavy password hashing and SMTP must run in a worker thread.
    "hashlib.scrypt",
    "hash_password",
    "verify_password",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
}


def _dotted(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def find_blocking_calls(source: str, filename: str) -> list[str]:
    tree = ast.parse(source, filename=filename)
    hits: list[str] = []
    for func in ast.walk(tree):
        if not isinstance(func, ast.AsyncFunctionDef):
            continue
        for node in ast.walk(func):
            if isinstance(node, ast.Call):
                name = _dotted(node.func)
                if name in BLOCKING_CALLS:
                    hits.append(f"{filename}:{node.lineno} {func.name}() calls {name}")
    return hits


def test_guard_has_teeth() -> None:
    bad = "import time\nasync def handler():\n    time.sleep(1)\n"
    assert find_blocking_calls(bad, "bad.py") == ["bad.py:3 handler() calls time.sleep"]
    good = "import asyncio\nasync def handler():\n    await asyncio.sleep(1)\n"
    assert find_blocking_calls(good, "good.py") == []


def test_package_async_code_never_blocks_the_event_loop() -> None:
    hits: list[str] = []
    for path in sorted(PACKAGE.rglob("*.py")):
        hits += find_blocking_calls(
            path.read_text(encoding="utf-8"), str(path.relative_to(PACKAGE))
        )
    assert hits == []
