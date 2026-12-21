SHELL := /bin/bash
COMPOSE_CMD ?= podman-compose
COMPOSE_FILE := deploy/compose/compose.yaml
COMPOSE_ENV ?= deploy/compose/.env
TRIVY_IMAGE ?= aquasec/trivy:0.58.2@sha256:665030f4d33a82c1e8d9d5e0453365842236723c1ee5cc3becca698268e66a56
CADDY_IMAGE ?= caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
OTEL_IMAGE ?= otel/opentelemetry-collector-contrib:0.119.0@sha256:36c35cc213c0f3b64d6e8a3e844dc90822f00725e0e518eaed5b08bcc2231e72
PROMETHEUS_IMAGE ?= prom/prometheus:v3.1.0@sha256:da1630c5102817ed365a523448c766e417030a53ec3dfbe064d429df504e023e
LOKI_IMAGE ?= grafana/loki:3.4.2@sha256:776847cc648cf21d309560fb9fde98dc0454156be0ababf252bbfca07dadf8af

.PHONY: help install lint typecheck test test-python test-web test-e2e audit docs-check pip-audit npm-audit sbom cve-scan compose-config caddy-validate validate-deploy up down logs migrate seed-admin dev-api dev-worker dev-web build backup restore

help:
	@echo "SEKIRA targets"
	@echo "  install        Sync Python workspace and install web dependencies"
	@echo "  lint           Ruff + web typecheck"
	@echo "  typecheck      mypy (API/worker/core) + TypeScript"
	@echo "  test           Python (real PostgreSQL 16) + web unit tests"
	@echo "  test-e2e       Playwright browser tests (mock API or live PLAYWRIGHT_BASE_URL)"
	@echo "  audit          Lint, typecheck, tests, e2e, config validation, docs check, audits, SBOM, CVE scan"
	@echo "  docs-check     Validate documentation metadata, links, and stale paths"
	@echo "  pip-audit      Audit Python dependencies"
	@echo "  npm-audit      Audit production web dependencies"
	@echo "  sbom           Generate CycloneDX SBOM into sbom/"
	@echo "  cve-scan       Scan repository dependencies for high/critical CVEs"
	@echo "  compose-config Validate deploy/compose/compose.yaml"
	@echo "  caddy-validate Validate deploy/caddy/Caddyfile"
	@echo "  validate-deploy Run all deployment config validators"
	@echo "  up/down/logs   Manage the Podman/podman-compose stack"
	@echo "  migrate        Run Alembic migrations"
	@echo "  seed-admin     Create a bootstrap admin (TOTP printed once)"
	@echo "  dev-api        Run FastAPI with reload on :8000"
	@echo "  dev-worker     Run the ARQ worker"
	@echo "  dev-web        Run Vite on :5173 (proxies /api to :8000)"
	@echo "  build          Build the web production bundle"
	@echo "  backup         Back up PostgreSQL, object store, and OpenBao"
	@echo "  restore        Restore a backup directory (BACKUP_DIR=...)"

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

docs-check:
	python3 scripts/check_docs.py

test: test-python test-web

test-python:
	uv run pytest

test-web:
	npm --prefix apps/web test

test-e2e:
	npm --prefix apps/web run test:e2e

pip-audit:
	uv run pip-audit

npm-audit:
	npm --prefix apps/web audit --omit=dev

sbom:
	mkdir -p sbom
	docker run --rm -v "$$PWD:/src:ro" -v "$$PWD/sbom:/out" $(TRIVY_IMAGE) \
		fs --quiet --format cyclonedx --output /out/sekira.cdx.json \
		--skip-dirs .git --skip-dirs .venv --skip-dirs apps/web/node_modules \
		--skip-dirs apps/web/dist /src

cve-scan:
	docker run --rm -v "$$PWD:/src:ro" $(TRIVY_IMAGE) \
		fs --quiet --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed \
		--skip-dirs .git --skip-dirs .venv --skip-dirs apps/web/node_modules \
		--skip-dirs apps/web/dist /src

audit: lint typecheck docs-check test test-e2e validate-deploy pip-audit npm-audit sbom cve-scan
	@echo "All audit gates passed."

compose-config:
	$(COMPOSE_CMD) --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) config

caddy-validate:
	docker run --rm --entrypoint caddy \
		-e SEKIRA_SITE_ADDRESS=https://localhost -e SEKIRA_TLS=internal \
		-v "$$PWD/deploy/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
		$(CADDY_IMAGE) validate --config /etc/caddy/Caddyfile --adapter caddyfile

validate-deploy:
	docker compose --env-file .env.example -f $(COMPOSE_FILE) config >/dev/null
	sh -n deploy/containers/api-entrypoint.sh
	sh -n deploy/openbao/entrypoint.sh
	sh -n deploy/postgres/init-app-role.sh
	bash -n deploy/backup/backup.sh
	bash -n deploy/backup/restore.sh
	python3 -m json.tool deploy/observability/grafana/dashboards/sekira-overview.json >/dev/null
	$(MAKE) caddy-validate
	docker run --rm \
		-v "$$PWD/deploy/otel/collector-config.yaml:/etc/otelcol-contrib/config.yaml:ro" \
		$(OTEL_IMAGE) validate --config=/etc/otelcol-contrib/config.yaml
	docker run --rm -e SEKIRA_METRICS_TOKEN=validate \
		-v "$$PWD/deploy/observability/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
		--entrypoint promtool $(PROMETHEUS_IMAGE) check config /etc/prometheus/prometheus.yml
	docker run --rm \
		-v "$$PWD/deploy/observability/loki-config.yaml:/etc/loki/loki-config.yaml:ro,z" \
		$(LOKI_IMAGE) -config.file=/etc/loki/loki-config.yaml -verify-config

up:
	$(COMPOSE_CMD) -p sekira --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) up -d --build

down:
	$(COMPOSE_CMD) -p sekira --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) down

logs:
	$(COMPOSE_CMD) -p sekira --env-file $(COMPOSE_ENV) -f $(COMPOSE_FILE) logs -f --tail=200

backup:
	./deploy/backup/backup.sh

restore:
	@test -n "$(BACKUP_DIR)" || (echo "BACKUP_DIR is required" >&2; exit 2)
	./deploy/backup/restore.sh "$(BACKUP_DIR)"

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
