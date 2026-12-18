SHELL := /bin/bash
COMPOSE_CMD ?= podman-compose
COMPOSE_FILE := deploy/compose/compose.yaml
COMPOSE_ENV ?= deploy/compose/.env

.PHONY: help install lint typecheck test test-python test-web audit compose-config up down logs migrate seed-admin dev-api dev-worker dev-web build

help:
	@echo "SEKIRA Phase 0 targets"
	@echo "  install        Sync Python workspace and install web dependencies"
	@echo "  lint           Ruff + web typecheck"
	@echo "  typecheck      mypy (API/worker/core) + TypeScript"
	@echo "  test           Python (real PostgreSQL 16) + web unit tests"
	@echo "  audit          Lint, typecheck, tests, and production npm audit"
	@echo "  compose-config Validate deploy/compose/compose.yaml"
	@echo "  up/down/logs   Manage the Podman/podman-compose stack"
	@echo "  migrate        Run Alembic migrations"
	@echo "  seed-admin     Create a bootstrap admin (TOTP printed once)"
	@echo "  dev-api        Run FastAPI with reload on :8000"
	@echo "  dev-worker     Run the ARQ worker"
	@echo "  dev-web        Run Vite on :5173 (proxies /api to :8000)"
	@echo "  build          Build the web production bundle"

install:
	uv sync --all-packages
	npm --prefix apps/web ci

lint:
	uv run ruff check apps packages conftest.py
	uv run ruff format --check apps packages conftest.py
	npm --prefix apps/web run typecheck

typecheck:
	uv run mypy apps/api/src apps/worker/src packages/sekira-core/src
	npm --prefix apps/web run typecheck

test: test-python test-web

test-python:
	uv run pytest

test-web:
	npm --prefix apps/web test

audit: lint typecheck test
	@echo "Web production dependency audit:"
	npm --prefix apps/web audit --omit=dev

compose-config:
	$(COMPOSE_CMD) --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) config

up:
	$(COMPOSE_CMD) -p sekira --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) up -d --build

down:
	$(COMPOSE_CMD) -p sekira --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) down

logs:
	$(COMPOSE_CMD) -p sekira --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) logs -f --tail=200

migrate:
	cd apps/api && ../../.venv/bin/alembic upgrade head

seed-admin:
	.venv/bin/sekira create-user --email "$${SEKIRA_ADMIN_EMAIL:-admin@example.com}" --role admin

dev-api:
	cd apps/api && ../../.venv/bin/alembic upgrade head && ../../.venv/bin/uvicorn sekira.main:app --reload --host 0.0.0.0 --port 8000

dev-worker:
	.venv/bin/arq sekira_worker.main.WorkerSettings

dev-web:
	npm --prefix apps/web run dev

build:
	npm --prefix apps/web run build