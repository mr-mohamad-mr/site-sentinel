# Contributing

```bash
uv venv -p 3.12 .venv
uv pip install --python .venv/bin/python -e . --group dev
.venv/bin/pytest -q -p no:cacheprovider --cov
.venv/bin/ruff check src tests scripts && .venv/bin/ruff format --check src tests scripts
.venv/bin/mypy
```

Rules the project keeps:

- Conventional Commits (`feat:`, `fix:`, `docs:` ...).
- Tests never contact real external hosts: use `respx`, the static DNS/TLS fakes in
  `tests/conftest.py`, or the local demo target.
- Every outbound scan request goes through `PoliteClient`. New checks are passive.
- New tables/columns come with an Alembic migration; the drift test must stay green.
- `ruff` (`select = ["ALL"]`) and `mypy --strict` stay clean.
- Report security issues privately, see [SECURITY.md](SECURITY.md).
