"""Post-scan notifications: signed webhooks and SMTP e-mail (only when SMTP is configured).

A channel fires when a scan introduces new findings at or above its ``min_severity``.
Webhook bodies are signed with HMAC-SHA256 (``X-SiteSentinel-Signature: sha256=<hex>``),
webhook hosts pass the same SSRF guard as scan targets, and redirects are never followed.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import smtplib
from collections.abc import Callable
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel import __version__
from site_sentinel.config import Settings
from site_sentinel.db.models import Finding, NotificationChannel, Scan, Target
from site_sentinel.diffing import ScanDiff
from site_sentinel.domain import NotificationKind
from site_sentinel.engine.netguard import Resolver, ensure_public_host, system_resolver

__all__ = ["Notifier", "build_payload", "sign_payload"]

logger = logging.getLogger(__name__)

SmtpSender = Callable[[Settings, EmailMessage], None]


def sign_payload(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def build_payload(scan: Scan, target: Target, new: list[Finding], fixed: int) -> dict[str, Any]:
    return {
        "event": "scan.completed",
        "scan_id": scan.id,
        "target": target.base_url,
        "grade": scan.grade,
        "score": scan.score,
        "new_findings": [
            {
                "check_id": f.check_id,
                "title": f.title,
                "severity": f.severity.value,
                "url": f.url,
            }
            for f in new
        ],
        "fixed_count": fixed,
    }


def _smtp_send(settings: Settings, message: EmailMessage) -> None:  # pragma: no cover - I/O
    host = settings.smtp_host or ""
    with smtplib.SMTP(host, settings.smtp_port, timeout=30) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_username and settings.smtp_password:
            smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
        smtp.send_message(message)


class Notifier:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver = system_resolver,
        smtp_sender: SmtpSender = _smtp_send,
    ) -> None:
        self._sessions = session_factory
        self._settings = settings
        self._transport = transport
        self._resolver = resolver
        self._smtp_sender = smtp_sender
        self.sent: list[tuple[str, str]] = []  # (kind, destination) for observability/tests

    async def __call__(self, scan_id: int, diff: ScanDiff[Finding]) -> None:
        async with self._sessions() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return
            target = await session.get(Target, scan.target_id)
            if target is None:
                return
            channels = list(
                await session.scalars(
                    select(NotificationChannel).where(
                        NotificationChannel.project_id == target.project_id
                    )
                )
            )
        for channel in channels:
            relevant = [f for f in diff.new if f.severity >= channel.min_severity]
            if not relevant:
                continue
            payload = build_payload(scan, target, relevant, len(diff.fixed))
            try:
                if channel.kind is NotificationKind.WEBHOOK:
                    await self._webhook(channel, payload)
                else:
                    await self._email(channel, payload)
            except Exception:
                logger.exception("notification %s to %s failed", channel.kind, channel.id)

    async def _webhook(self, channel: NotificationChannel, payload: dict[str, Any]) -> None:
        host = urlsplit(channel.destination).hostname or ""
        await ensure_public_host(
            host, allow_private=self._settings.allow_private_targets, resolver=self._resolver
        )
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"SiteSentinel/{__version__} webhook",
            "X-SiteSentinel-Event": payload["event"],
        }
        if channel.secret:
            headers["X-SiteSentinel-Signature"] = sign_payload(channel.secret, body)
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._settings.webhook_timeout_seconds,
            follow_redirects=False,
            trust_env=False,  # the SSRF check above must see the real destination
        ) as client:
            response = await client.post(channel.destination, content=body, headers=headers)
            response.raise_for_status()
        self.sent.append(("webhook", channel.destination))

    async def _email(self, channel: NotificationChannel, payload: dict[str, Any]) -> None:
        if not self._settings.smtp_enabled:
            logger.info("e-mail channel %s skipped: SMTP is not configured", channel.id)
            return
        message = EmailMessage()
        message["From"] = self._settings.smtp_from or ""
        message["To"] = channel.destination
        count = len(payload["new_findings"])
        message["Subject"] = f"[SiteSentinel] {count} new finding(s) on {payload['target']}"
        lines = [
            f"Scan {payload['scan_id']} of {payload['target']} finished: grade {payload['grade']}.",
            "",
            *(
                f"- [{f['severity'].upper()}] {f['title']} ({f['url']})"
                for f in payload["new_findings"]
            ),
            "",
            f"{payload['fixed_count']} finding(s) were fixed since the previous scan.",
        ]
        message.set_content("\n".join(lines))
        await asyncio.to_thread(self._smtp_sender, self._settings, message)
        self.sent.append(("email", channel.destination))
