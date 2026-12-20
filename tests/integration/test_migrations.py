from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from site_sentinel.db import Base

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def _config(db: Path) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db}")
    return cfg


def test_upgrade_matches_models_and_downgrade_is_clean(tmp_path: Path) -> None:
    db = tmp_path / "migrate.db"
    cfg = _config(db)
    command.upgrade(cfg, "head")

    sync_engine = create_engine(f"sqlite:///{db}")
    with sync_engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        assert diff == [], f"models and migrations drifted: {diff}"
        tables = set(inspect(conn).get_table_names())
    assert {"projects", "targets", "scans", "findings", "alembic_version"} <= tables

    command.downgrade(cfg, "base")
    with sync_engine.connect() as conn:
        assert set(inspect(conn).get_table_names()) == {"alembic_version"}
    sync_engine.dispose()


def test_0002_upgrades_a_database_that_already_has_scans(tmp_path: Path) -> None:
    """New NOT NULL columns need server defaults, or existing rows break the upgrade."""
    db = tmp_path / "data.db"
    cfg = _config(db)
    command.upgrade(cfg, "0001")
    sync_engine = create_engine(f"sqlite:///{db}")
    with sync_engine.begin() as conn:
        conn.execute(
            text("INSERT INTO projects (id, name, created_at) VALUES (1, 'p', '2026-01-01')")
        )
        conn.execute(
            text(
                "INSERT INTO targets (id, project_id, base_url, hostname, verification_token, "
                "created_at) VALUES (1, 1, 'https://example.com', 'example.com', 't', '2026-01-01')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO scans (id, target_id, status, check_errors, created_at) "
                "VALUES (1, 1, 'succeeded', '{}', '2026-01-01')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO findings (id, scan_id, check_id, title, severity, category, url, "
                "remediation, evidence) VALUES (1, 1, 'headers.csp', 't', 'low', 'headers', "
                "'https://example.com/', 'r', '{}')"
            )
        )
    command.upgrade(cfg, "head")
    with sync_engine.connect() as conn:
        row = conn.execute(text("SELECT attempts, checks_run, category_scores FROM scans")).one()
        assert row == (0, "[]", "{}")
        assert conn.execute(text("SELECT fingerprint FROM findings")).scalar_one() == ""
    sync_engine.dispose()
