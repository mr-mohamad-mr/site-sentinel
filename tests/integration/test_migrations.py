from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect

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
