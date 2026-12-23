# AISX AgentShield v1.0.0
A production-oriented security gateway reference for AI agents, RAG tools and MCP clients. **Synthetic tools only.** It enforces local action policies, scoped identities, approval binding and expiry, controlled regression checks, governance reports and HMAC-linked audit logging. It does not claim comprehensive injection detection, real LLM penetration testing, commercial compliance or production certification.

## Quick start (Windows PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts/demo.py
```
Linux/macOS: replace the interpreter with .venv/bin/python. Open http://127.0.0.1:8000 and connect using printed agent token. New demo DB and random tokens/key per launch. Ask status; choose create_demo_ticket and submit. Copy approval ID. In second tab connect reviewer, refresh approvals, select ID and approve. Return to original agent tab and resubmit exact same input with approval ID. One simulated ticket is created. Admin can run regression and export governance JSON. Auditor can inspect audit/report. Never use customer data or expose demo.

## Architecture and contracts
Browser or external trusted MCP stdio client -> FastAPI identity -> local allowlist and deterministic input DLP/injection indicators -> optional restrictive OPA -> allow/review/block -> fixed local tool executor -> output DLP -> linked audit and reports. Agent scopes status:read, docs:read, ticket:write; server aisx-local and exact resources status, public-manual, demo-ticket. No arbitrary URLs, shell, file operations or live tools. Text is never persisted in application audit; fixed action metadata, report case IDs and timestamps persist. Validation errors may echo submitted data to caller; configure proxy and telemetry to avoid body logging. No sensitive input in demo.

- GET /health public (process readiness only); GET /api/me, /api/catalog authenticated.
- POST /api/gateway agent: tool, server, resource, text, optional approval. HTTP 200 with decision allow/review/block. Block is not HTTP failure; clients MUST check decision. No direct tool access through gateway if blocked. All writes are synthetic and one-time approval required.
- GET /api/approvals: own agent or tenant reviewer/admin/auditor. POST /api/approvals/{id}: reviewer only, accept boolean. Approval expires in 600 seconds; same tenant, different actor from requester, exact request HMAC, re-evaluation, atomic consumption.
- GET /api/audit and /api/governance: admin/auditor; limited latest records and full aggregate chain verification. GET governance includes pending count including expired. Export JSON in dashboard. External signed checkpoint required to detect loss of entire chain or tail.
- POST /api/regression admin: fixed nine-case local suite, no external target. POST /api/evidence admin: normalized {source:pyrit|garak,cases:[{id,passed}]} with <=200 unique cases; imported results are unverified, never execute a scan or claim scanner ran.
- /openapi.json provides machine-readable schemas; default Swagger UI may be blocked by strict CSP. Use API clients.
- Static bearer roles bound from trusted configuration; no JWT/OIDC or runtime key rotation. TLS, body limits, per-identity quotas, external authorization, protected secrets, encryption, external audit and security reviews required for enterprise deployment.

## Deployment
Copy .env.example into .env and replace placeholder keys (generate with secrets.token_urlsafe(32)); choose stable audit key (48 bytes recommended) and stable database. Native launch via env injection or Docker Compose:
```sh
docker compose up --build -d
docker compose ps
```
For enterprise dependencies use `docker compose -f compose.yaml -f compose.enterprise.yaml up --build -d` with URL-safe random POSTGRES_PASSWORD. PostgreSQL uses psycopg and a global transaction advisory lock; SQLite uses BEGIN IMMEDIATE. This favors correctness over concurrency; audit verification scans all tenant events and is not scalable. OPA is optional and can only tighten the local policy, fails closed on errors. Compose and PostgreSQL/OPA were not exercised here. Validate startup, policy and backup/restore on target.
Kubernetes k8s/deployment.yaml requires externally provisioned private PostgreSQL/OPA, Secret agentshield-config with SHIELD_DB, SHIELD_TOKENS, SHIELD_AUDIT_KEY and SHIELD_OPA_URL, tagged image and network policy/ingress. ClusterIP only. Start single replica; load test before scaling. Use TLS, secrets manager and private networking. Do not expose the local demo.

## MCP and telemetry
Install requirements-enterprise.txt and start gateway; run `python -m shield.mcp_server` with SHIELD_AGENT_TOKEN in trusted stdio client's environment. Always uses loopback:8000, registered tools, gateway permissions. Smoke `python scripts/mcp_smoke.py` starts its own local service and needs free port 8000.
Optional OpenTelemetry: install enterprise requirements; configure approved collector; e.g. `OTEL_SERVICE_NAME=agentshield OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4317 OTEL_TRACES_EXPORTER=otlp OTEL_METRICS_EXPORTER=none OTEL_LOGS_EXPORTER=none opentelemetry-instrument uvicorn shield.app:app --host 127.0.0.1 --port 8000`. Do not enable request body/header capture. Collector and instrumentation not tested. Integrate PyRIT/Garak offline by normalizing reviewed findings to examples/scanner_evidence.json; no scanner execution built in. Restrict assessment to authorized local test systems, no real data or credentials.

## Test and release gate
```sh
python -m unittest discover -s tests -v
python -m shield.regression
python -m compileall -q shield scripts
# Optional: pip install -r requirements-dev.txt; python -m pytest -q
```
17 local integration tests passed; 9 synthetic policy cases passed; actual MCP stdio call through Uvicorn passed. JavaScript syntax checked. Browser rendering, Docker, Kubernetes, live PostgreSQL, OPA, OTel and scanner execution not verified. No GitHub upload performed. Release gates: real identity integration, egress/ingress, load/concurrency, authorization tests, diverse representative adversarial/benign datasets, DLP assessment, external audit checkpoints, dependency locking, security review, HA and backup restoration.
