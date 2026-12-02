# Project guide for Claude

This is the billing API (FastAPI + Postgres). Python 3.12, managed with `uv`.

## Commands
- `uv sync` to install
- `uv run pytest -q` for tests; `uv run pytest -m "not slow"` for the fast loop
- `uv run ruff check . && uv run mypy src`

## IMPORTANT rules
- NEVER commit `.env`, `*.pem`, or anything under `secrets/`. They are gitignored for a reason.
- NEVER run `alembic downgrade` or `DROP` statements against any database without asking me first.
- ALWAYS create a new Alembic revision instead of editing an existing one under `migrations/versions/`.
- Do not push to `main`. Open a branch named `claude/<short-topic>`.
- If a test is flaky, report it; do not delete or skip it.

## Architecture
- `src/billing/api/` routers only; business logic lives in `src/billing/services/`.
- Money is `Decimal` with 2 dp; use `billing.money.quantize()`.
- Outbound HTTP goes through `billing.http.client()` which sets timeouts and retries.
