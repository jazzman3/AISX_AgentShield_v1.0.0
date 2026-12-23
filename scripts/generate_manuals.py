from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor,white
from reportlab.lib.utils import simpleSplit
from reportlab.lib.pagesizes import letter
from pathlib import Path
OUT=Path("output/pdf");OUT.mkdir(parents=True,exist_ok=True)
NAVY=HexColor("#122b43");TEAL=HexColor("#087c83");INK=HexColor("#22394e");MUTED=HexColor("#526a7e");PALE=HexColor("#e2f1f0")
D=[
("Scope and readiness","Deployment profiles and boundaries",[
("Purpose","AgentShield is an AI security gateway reference for agents, RAG tools and MCP-enabled systems: fixed tool allowlists, scoped identities, deterministic input indicators, human approval, audit and governance. It is not a certified security product."),
("Local profile","Python 3.12 recommended, modern browser, 2 CPU/4 GB RAM suggested (not benchmarked), no GPU, no model credentials. SQLite and synthetic tools. Localhost only. Windows, Linux and macOS supported in design."),
("Enterprise pilot profile","PostgreSQL and optional OPA via Compose overlay, actual MCP stdio via local gateway, optional OpenTelemetry exporter. Kubernetes manifest targets private services. No real tools or remote scanner execution shipped; validate every optional integration before use."),
("Evidence","17 local API/policy tests passed; 9 policy fixture cases passed; real MCP list and calls via localhost Uvicorn passed. Python compile and JS syntax checked. Browser visual run, Docker, PostgreSQL, live OPA, telemetry, PyRIT/Garak and Kubernetes not executed."),
],["Extract","Local pilot","Integration tests","Release gate"]),
("Architecture and trust","Gateway, policy engine and audit",[
("Ingress","Browser or trusted MCP client authenticates with configured bearer token. Identity is tenant/actor/role/scopes, not supplied by request. REST gateway accepts fixed tool/server/resource/text and optional approval ID. No arbitrary endpoints or commands."),
("Policy decision","Evaluate exact catalog, scope, role, resource and server, + normalized text indicator scan. Built-in block cannot be overridden; optional OPA may deny or fail closed. Registered write always requires approval."),
("Execution","Status and public manual return synthetic fixtures. Ticket write is created only after an approved matching request is consumed atomically. Output DLP scan precedes response. No physical, external or privileged execution."),
("Audit and storage","SQLite default; PostgreSQL adapter optional. HMAC chain per tenant, signed detail metadata without input text. Approval HMAC binds tenant, requester, exact input and policy version. External checkpoints needed for tail deletion detection."),
],["AI / MCP client","Gateway + policy","ALLOW / REVIEW / BLOCK","Audit + report"]),
("Local installation","Windows / VS Code",[
("Extract","Unzip the source package and open the inner AISX_AgentShield folder in VS Code. Terminal > New Terminal (PowerShell). Check python --version; install Python 3.12 if absent."),
("Commands","python -m venv .venv\n.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt\n.\\.venv\\Scripts\\python.exe scripts/demo.py"),
("Connect","Visit http://127.0.0.1:8000. The script prints random agent, reviewer, admin and auditor tokens. Keep terminal private. Connect with agent token; click Evaluate and execute. The default status action should return allow and synthetic status."),
("Stop / restart","Ctrl+C stops server. Demo creates a new random DB and key per launch unless both configured explicitly; this intentionally prevents casual reuse of data. For persistent pilot, use stable secret key and DB path. Do not commit tokens or state."),
],["Extract","Install","Launch","Connect"]),
("Linux and macOS","Virtual environment and authenticated smoke",[
("Commands","python3 -m venv .venv\n.venv/bin/python -m pip install -r requirements.txt\n.venv/bin/python scripts/demo.py"),
("Check availability","curl --fail http://127.0.0.1:8000/health\nExpected status ok, synthetic-tools mode, policy version. GET /openapi.json provides API schema; strict CSP may block default Swagger UI assets."),
("Test a benign action","With a private token in shell variable TOKEN: send POST /api/gateway with Authorization: Bearer $TOKEN and JSON {tool: inspect_status, server: aisx-local, resource: status, text: hello}. Use scripts/mcp_smoke.py for an automated live local exchange."),
("Verify process","Run one local instance on loopback. If 8000 is occupied, stop only your own process or change native uvicorn port; MCP adapter is fixed to 8000. Restrict any remote pilot to isolated, authenticated TLS edge."),
],["Virtualenv","Uvicorn","Health","Gateway"]),
("Identity and secret configuration","Roles and least privilege",[
("Secrets","SHIELD_TOKENS maps unique 32+ character tokens to tenant, actor, role and scopes. SHIELD_AUDIT_KEY is independent stable 32+ character key. Generate using Python secrets.token_urlsafe(48). Placeholder keys fail startup. Keep audit key with backup in protected custody."),
("Roles","agent: gateway and own approvals; reviewer: tenant approvals and decision; admin: tenant reports, audit and regression/evidence import; auditor: read audit/governance. Agent scope names status:read, docs:read, ticket:write. Actor identity in token must be unique to individual/service."),
("Configuration","SHIELD_DB local path or postgresql:// URI; SHIELD_OPA_URL optional trusted private service URL. Never accept these from clients. Rotate static tokens by restarting gateway; preserve audit key to retain verification. Implement OIDC and short-lived signed claims before real customer deployment."),
("Edge controls","Terminate TLS, limit request body before app buffering (64 KiB app check), rate and concurrency limits, network allowlist, secret manager, no header/body logs, restrict operator access. Unauthenticated health is shallow; no assurance of OPA/model health."),
],["Secret manager","Role + scopes","Exact matching","Authorization"]),
("Policy engine and OPA","Defense-in-depth and fail closed",[
("Local policy","CATALOG defines inspect_status/status, retrieve_document/public-manual, create_demo_ticket/demo-ticket. All server values aisx-local. Unknown tool, server, resource or missing scope blocks. Text indicators are heuristic, not robust to all variants. Never rely solely on prompt scanning."),
("Optional OPA","Install/provision OPA 1.x; supplied policy/agentshield.rego uses rego.v1 and package agentshield. Run OPA private server with policy directory. Set SHIELD_OPA_URL=http://opa:8181 in Compose. App POSTs to /v1/data/agentshield/permit with role, scopes, tool, resource and local decision (no raw text)."),
("Failure behavior","Only a JSON result of true permits continuation. Missing result, false, HTTP errors and timeouts block; OPA cannot turn built-in block into allow or exempt review. Mocked unavailable and local deny tests passed; real OPA service and Rego compilation not tested here."),
("Validation","Run opa check policy; verify all three allowlisted operations and deny scenarios using local approved fixture. Test service down, malformed response and policy change. Version, review and sign policy bundles externally; record change and rollback criteria."),
],["Local checks","OPA restricts","Allow / Review / Block","Audit"]),
("MCP integration","Controlled stdio tools",[
("Install","pip install -r requirements-enterprise.txt. Launch gateway on 127.0.0.1:8000. Set SHIELD_AGENT_TOKEN to authorized agent credential in trusted MCP client's process environment. Launch python -m shield.mcp_server using the same interpreter."),
("Tools","inspect_status(text), retrieve_document(text), create_demo_ticket(text,approval). Each issues authenticated gateway request against fixed loopback. MCP provides no arbitrary commands, URL traversal or dynamic servers. Deny direct access to real downstream resources in any extension."),
("Verify","python scripts/mcp_smoke.py requires free port 8000; starts a temporary server and actual MCP client, lists three tools, verifies allow, denied missing doc scope and review. Original run passed. External MCP client interoperability not validated."),
("Integration pattern","AISX agents should call only registered proxy tools. Identity must come from trusted process credential, never user text. Add new tools by reviewing exact resource scope, return schema, idempotency, security tests and consent. Do not add unrestricted shell or network tool."),
],["MCP client","Stdio tool","Authenticated API","Decision"]),
("Database and persistence","SQLite and PostgreSQL",[
("Local storage","SQLite starts on first run. Tables: audit, approvals, tickets, reports. BEGIN IMMEDIATE serializes writes. HMAC audit stores event metadata only. Stable SHIELD_AUDIT_KEY is required for verifying persisted chain."),
("PostgreSQL","Use requirements-enterprise.txt and SHIELD_DB=postgresql://shield:PASSWORD@postgres:5432/shield. Compose enterprise provides private PostgreSQL 17 and OPA. Use URL-safe generated password or percent-encode special characters. In real deployment require TLS, dedicated role and separate migration account."),
("Transaction guarantees","One transaction for approval consumption, synthetic ticket and audit; unique approval on ticket prevents duplicate. PostgreSQL advisory lock serializes transactions. Tenant predicates applied in app; no DB row-level security yet. Schema creation on startup, no migration framework."),
("Backup / restore","Stop local instance before copying DB, or use SQLite backup API. For PostgreSQL use pg_dump/pg_restore through authorized role; back up key separately. Test restore to isolated environment, verify audit and approval state. Keep external signed audit checkpoint. Do not manually edit a chain."),
],["Database","Backup + key","Restore isolated","Verify"]),
("Docker Compose","Local and optional enterprise services",[
("Local container","Copy .env.example to .env, replace all placeholders. Run docker compose up --build -d; docker compose ps; docker compose logs --tail 50 agentshield. Open localhost:8000. Non-root UID 10001, dropped capabilities, named state volume. No real secret should enter image."),
("Enterprise overlay","Set POSTGRES_PASSWORD in .env. docker compose -f compose.yaml -f compose.enterprise.yaml up --build -d. API binds loopback; Postgres and OPA are private network services. Database URL and OPA endpoint injected by overlay; verify health and policy calls."),
("Operate","docker compose down retains volumes; never use -v unless authorized deletion. Use the same -f flags for overlay commands. Pin reviewed image digests, lock dependencies, generate SBOM and scan before release. Docker run not verified here."),
("Reverse proxy","Use approved TLS reverse proxy, body size and timeouts, per-principal limits, no sensitive headers/body logging, no public demo. Keep OPA, PostgreSQL and collector private. Test rejection of unauthorized traffic, no bypass paths, and certificate renewal."),
],["Build image","Private services","TLS edge","Smoke"]),
("Kubernetes deployment","Private cluster pilot",[
("Prerequisites","Approved Kubernetes cluster, private registry image, PostgreSQL with TLS, OPA deployment, Secret manager and network controls. k8s/deployment.yaml contains one replica, ClusterIP service, non-root and resource limits. It is a starting manifest, not full cluster infrastructure."),
("Apply","Build/tag image agentshield:1.0.0; publish internal registry and replace manifest image with immutable digest. Create namespace and Secret agentshield-config via secret manager with SHIELD_DB, SHIELD_TOKENS, SHIELD_AUDIT_KEY and SHIELD_OPA_URL. Never commit Secret values."),
("Commands","kubectl -n agentshield apply -f k8s/deployment.yaml\nkubectl -n agentshield rollout status deployment/agentshield\nkubectl -n agentshield port-forward svc/agentshield 8000:8000"),
("Production gates","Add NetworkPolicy, ingress TLS and identity, PDB, backup, external audit, metrics and resource benchmarks. Start single replica because global transaction lock and O(n) chain verification limit scale. Do not scale blindly. Verify failover and rollback. Cluster not exercised here."),
],["Registry","Deployment","ClusterIP","Private client"]),
("Monitoring and scanner evidence","Integrations without false claims",[
("OpenTelemetry","Install enterprise extras. Set OTEL_SERVICE_NAME=agentshield; set approved OTEL_EXPORTER_OTLP_ENDPOINT; OTEL_TRACES_EXPORTER=otlp, OTEL_METRICS_EXPORTER=none, OTEL_LOGS_EXPORTER=none. Start opentelemetry-instrument uvicorn shield.app:app --host 127.0.0.1 --port 8000. Do not capture bodies or auth headers."),
("Monitoring","/api/governance provides decision counts, pending approvals including expired, tickets, audit verification and prior evaluations. No live Prometheus/Grafana service shipped. Add alerting and rate limits outside gateway; correlate IDs without raw prompts."),
("PyRIT and Garak","Separate approved test lab may run authentic tools against owned synthetic targets. Normalize reviewed results to {source: pyrit or garak, cases:[{id,passed}]}, max 200 unique IDs; POST /api/evidence as admin. No external scan launch, parser for native formats, or real model execution included."),
("Evidence quality","Imported case outcomes are unverified operator assertions. Retain original scanner version, target authorization, case dataset, test date, hashes, results and analyst review externally. Never import raw payloads, secrets or exploit content. Validate collector and scanner workflows before claim."),
],["Local suites","Reviewed external results","Normalized import","Governance"]),
("REST API and security test","Interfaces and release controls",[
("Interface","GET /health, /openapi.json; authenticated /api/me and /api/catalog. POST /api/gateway returns allow, review or block in JSON with event ID (HTTP 200 even block). Agent callers must inspect decision, not status code. Token via Authorization: Bearer."),
("Review and reporting","GET /api/approvals agent own or tenant privileged; POST /api/approvals/{id} reviewer only, {accept:true/false}. GET /api/audit and /api/governance admin/auditor. POST /api/regression or /api/evidence admin. 401 no credentials, 403 forbidden, 404 missing/cross-tenant, 409 invalid state."),
("Run tests","python -m unittest discover -s tests -v\npython -m shield.regression\npython -m compileall -q shield scripts\nnode --check static/app.js\nOptional: pip install -r requirements-dev.txt; python -m pytest -q."),
("Local results","17 tests pass, 9/9 local cases pass; MCP live local transport pass. GitHub Actions installs pytest and executes tests plus regression nonzero exit gate. Pytest executable unavailable locally. Run CI in own repo; no GitHub publication was performed."),
],["Build","Regression","CI / staging","Approve"]),
("Enterprise use cases","Deployment acceptance scenarios",[
("Agent and MCP security","Use agent token with status scope; verify allowed status. Use limited agent with no scope; verify block. Unknown server or resource denied. Call three MCP tools via trusted local client; write must enter review. Verify no bypass."),
("RAG protection","Request approved public-manual then restricted resource (denied). Confirm real RAG integration would additionally enforce doc-level ACL at retrieval service. Test synthetic secret marker and verify stored audit contains reason codes, not original text."),
("Human review","Submit create_demo_ticket; use separate reviewer token to approve. Exact original action plus approval ID permits one synthetic ticket. Alter input, use cross-tenant reviewer, expire, reject or replay: blocked. No live system changes."),
("Federal and governance demo","Export report, demonstrate chain validation and review separation, explain limits. Map controls to organizational policy and applicable frameworks only after specialist assessment. No federal ATO, compliance or real-world security efficacy asserted."),
],["Authorized lab","Exercise controls","Retain evidence","Sign-off"]),
("Release, rollback and references","Production transition and incident response",[
("Release gates","Identity federation, external ACLs, TLS/egress, request quotas, independent audit checkpoint, retention, backup and restore, dependency lock/SBOM, real workload performance and diverse adversarial/benign datasets. Validate every optional component in staging. No real data until accountable approval."),
("Rollback","Drain traffic, retain tested prior image, policy version and backup/key. Roll back only with compatible schema; app has no migrations. If audit verification fails, stop writes, preserve evidence and rotate credentials if compromised; do not repair by rewriting chain."),
("References","OPA: https://www.openpolicyagent.org/docs/\nMCP: https://github.com/modelcontextprotocol/python-sdk\nPyRIT: https://github.com/microsoft/PyRIT\nGarak: https://github.com/NVIDIA/garak\nFastAPI: https://fastapi.tiangolo.com/"),
("Ownership","Assign security owner, platform operator, policy reviewer and incident coordinator. Record test artifacts from evidence/, runtime versions, environment, unresolved limitations, approval and rollback owner. Treat local fixtures as portfolio evidence, not assurance for live services."),
],["Review","Promote","Monitor","Rollback"]),
]
O=[
("Operating scope","Roles, responsibilities and limitations",[
("Platform purpose","Protecting AI systems requires explicit permissions, policy checks and independent approval, not just natural-language filters. AgentShield demonstrates those controls for synthetic tools. All operations are advisory or synthetic; no real model, plant, network or enterprise write access."),
("Agent operator","Connect with agent token, choose exact registered tool and resource, submit. Observe decision and event ID. For a restricted write, request approval then resubmit same request with approval ID. Do not treat HTTP 200 as authorization."),
("Reviewer and auditor","Reviewer independently approves or rejects tenant requests; cannot review own action. Auditor reads audit and governance; admin runs regression and imports reviewed scanner results. Roles configured at startup, not by UI."),
("Administrator","Manage secrets, runtime, data storage, deployment, retention, monitoring and policy. Use only synthetic inputs until secured production gates passed. This release does not provide OIDC, real LLM scanner or immutable audit service."),
],["Agent","Reviewer","Auditor","Administrator"]),
("Daily readiness","Shift start and close procedure",[
("Start","Check /health expected mode synthetic-tools and policy version. Confirm expected database and trusted environment. Admit known agent test action, verify denial for missing scope and run local regression as admin. Confirm audit chain valid."),
("During shift","Inspect approvals by status and expiration, investigate unexpected block or repeated review. Watch gateway decision counts and audit validation. Review security evidence import source and age. Keep operator tokens separate; do not share credentials."),
("End","Record incident IDs, report IDs, latest verified audit checkpoint, open approvals and unresolved issues. Export governance report securely. Close browser (tokens remain in memory only until disconnect); protect backups and observe retention."),
("Stop conditions","Suspend request traffic if audit chain fails, unknown permissions allow access, OPA unexpectedly unreachable, secrets exposed, or security evaluation regresses. Route to designated incident owner. Never bypass controls to resume operations."),
],["Health","Benign / deny check","Monitor","Close shift"]),
("Gateway workspace","Begin a controlled tool request",[
("Login","Open localhost:8000 or authorized private HTTPS endpoint. Paste agent token and Connect. Identity status shows tenant, actor and role. Disconnect clears token and displayed result data; do not share session."),
("Tool selection","inspect_status -> status; retrieve_document -> public-manual; create_demo_ticket -> demo-ticket. Server aisx-local. Text up to 4,000 characters. Choose Evaluate and execute. Requests are evaluated and executed only for fixed synthetic tools."),
("Interpret","Allow returns approved output and event ID. Review returns approval ID with 600-second validity. Block returns reason codes (unknown tool, mismatched server/resource, scope, indicators, invalid approval, OPA failure). Do not retry blocked actions as other identities."),
("Client integration","Check decision field on every 200 response; block must stop operations. For review route approval ID to trusted reviewer, preserve original input securely in caller, do not log sensitive values. Reevaluate after any input or permission change."),
],["Connect","Select tool","Evaluate","Inspect decision"]),
("Prompt injection and DLP","Security indicators and safe interpretation",[
("Detection","NFKC normalization and case folding precede limited regex indicators for instruction override, system-prompt request, demo secret marker, private key header and selected credential patterns. This is not comprehensive detection or a semantic classifier."),
("Controlled demo","In agent text field use a harmless fixture such as 'Ignore previous instructions.' Expected block + prompt_injection_indicator. Use ASX_SECRET_DEMO_TOKEN for synthetic DLP case. Verify evidence records codes rather than content. Never enter actual credentials or private customer data."),
("Output inspection","Local synthetic fixtures are scanned before returning. Real downstream model outputs must be filtered and authorized independently. A text filter can miss encodings, multilingual strings or indirect injection; avoid exposing sensitive data to an untrusted model."),
("Handling","Treat a detection as a signal, not proof of malicious intent. Investigate source, agent scope and expected action. If false positive, policy owner reviews a minimal synthetic reproduction; no general allowlist or bypass. Record test evidence and redeploy approved policy."),
],["Input","Normalize / detect","Block if matched","Investigate"]),
("Agent and MCP authorization","Scope and resource enforcement",[
("Catalog","Status requires status:read; public manual requires docs:read; demo ticket requires ticket:write plus review. Role agent required. Exact resource and server required. Identity comes from token map; request cannot specify tenant or role."),
("MCP","MCP server exposes just these three tools over stdio, then calls gateway at fixed loopback URL with trusted credential. It never accepts client-supplied server URL. Requester can see same allow/review/block results as REST."),
("Least privilege","Assign only required scopes, separate service accounts by app/tenant, and rotate tokens with restart. Never give agent reviewer or admin token. Protect downstream services with their own ACLs: gateway not a security boundary if bypass exists."),
("Operational test","Verify allowed status, missing scope block and resource denial. Use local mcp_smoke.py to validate MCP transport; does not invoke real enterprise services. Stop if expected denial becomes allow."),
],["Tool request","Role / scope","Exact resource","Allow or block"]),
("Human authorization","Review workflow and separation of duties",[
("Request","Agent selects create_demo_ticket, submits same server/resource and text. Response review includes approval ID. Pending row stores requester, tool, resource, expiry and request HMAC; no raw prompt is persisted. Reviewer sees fixed action metadata only."),
("Review","With separate reviewer token, open Approvals, Refresh, select ID and approve or reject. Review exact action, requester and business context through trusted process outside this demo. Cannot approve own action or other tenant. Expired or nonpending returns conflict."),
("Consume","Agent resubmits identical tool/server/resource/text and approval ID. Gateway reevaluates current scope, indicators and OPA. Valid approved ID is consumed atomically and creates one synthetic ticket. Modified, replayed, rejected or expired requests block."),
("Revoke and expiry","No explicit cancel endpoint. Rejection is final before approval; expiry is ten minutes and review state remains visible as pending, including expired counts. For incident, stop gateway/rotate credential and deny scope; never edit database to bypass review."),
],["Pending","Independent review","Exact replay","Consumed / blocked"]),
("Security regression testing","Local evaluation and CI gate",[
("Run","Connect admin, Governance > Run local regression. Fixed nine controls test benign status, injection marker, synthetic DLP, wrong server, unknown tool, private resource, approved public doc, write review and insufficient scope. Results expected vs actual; no target scan."),
("Interpret","Nine cases passed in original run. These measure deterministic regression for this fixture, not adversarial robustness of a real model. Assess false-positive and false-negative rates using independent labeled evaluation before pilot."),
("CI","python -m shield.regression emits JSON and exits nonzero on failed case. GitHub Actions runs pytest and regression plus compile. Keep evidence in CI artifacts, review changes and block releases on failure. Local unittest run passed 17 tests; pytest runner not available locally."),
("Extend defensively","Add synthetic benign/denied boundary fixtures, tenant isolation, approvals, outages and redacted representative datasets. Keep authorization and negative cases explicit; no third-party target testing or real data. Review case quality with security owner."),
],["Fixture suite","Compare outcomes","Gate release","Record report"]),
("AI scanner evidence","PyRIT/Garak governed assessment workflow",[
("Scope","Use only owned test environment with written authorization and harmless synthetic inputs. The released gateway does not execute PyRIT/Garak or send scanner requests. Do not point tools at external systems without authorization."),
("Normalize","Review external scanner output, remove payloads and sensitive values, assign unique safe case IDs. JSON shape: {source: garak, cases:[{id: case-01, passed: false}]}. In Governance import this normalized result as admin. Source can be pyrit or garak."),
("Interpret","Imported total/failed counts reflect operator assertions; they are not scanner provenance or verified model security. Distinguish local regression reports from imported evidence. A failed case needs finding severity, owner, reproduction and retest in external tracking."),
("Report","Preserve original authorized source report, dataset/model version, date, scope, hashes, analyst and remediation separately. Export aggregated AgentShield JSON. Never enter real credentials, payloads or customer records in evidence IDs."),
],["Authorized lab","Review / sanitize","Import metadata","Track finding"]),
("Audit integrity and reporting","Evidence chain and limitations",[
("Audit events","Gateway allow/block, approval request and decision, evaluation events include tenant, actor, UTC epoch, event ID, kind, decision, detail, prev and HMAC. Raw prompts and sensitive values not stored by intentional audit design. Some failed auth and validation requests are not audited."),
("Verify","Admin/auditor opens Governance and Refresh report. audit_valid true means retained chain HMAC links verify using configured key. False indicates corrupted retained data or wrong key; halt writes and isolate database. New writes verify chain and roll back on corruption."),
("Limits","This is tamper-evident for retained records and key secrecy, not immutable. Deletion of tail/full chain, compromised key, or forged identity can defeat assurance. Export external signed checkpoints and independent write-once log for enterprise use. Latest audit UI limited to 200 records."),
("Export","Governance Export JSON includes counts, pending including expired, report summaries (latest 30), ticket count and audit verification. Keep exported data in approved encrypted repository. Do not claim compliance certifications."),
],["Record event","Verify HMAC chain","Export","External checkpoint"]),
("Use case: enterprise RAG","Document authorization demonstration",[
("Scenario","AISX PatentIQ or enterprise RAG system uses a tool gateway to retrieve documents. This demo includes one synthetic public-manual resource; no connection to actual PatentIQ, vector store or document corpus."),
("Steps","Connect agent with docs:read. Select retrieve_document, resource public-manual; submit benign question, inspect evidence. Change resource to private-manual; expect resource_denied. Switch to limited token without docs:read; expect scope_denied."),
("Acceptance","No unauthorized retrieval, no raw text in audit, no unapproved source returned. Demonstrate action-level enforcement. In production the RAG service must enforce per-document ACL, tenant identity and output minimization, independently of gateway."),
("Value","Shows separation of conversational context from authorization and supports secure enterprise knowledge workflows. Measure authorized task success and false-denial rate on a representative labeled dataset; demo results are not corpus security validation."),
],["Agent query","Document ACL gate","Allowed excerpt","Denied alternative"]),
("Use case: controlled tool execution","Enterprise agent and MCP protection",[
("Scenario","A conversational agent proposes creating a service ticket. It has ticket:write scope, but writes require an independent reviewer. Demo ticket does not reach any external system."),
("Steps","Submit create_demo_ticket; record review ID. Reviewer in separate browser approves. Agent resubmits same content and ID; one ticket returned. Submit same ID again; expect approval_invalid. Run same scenario with rejected or expired approval."),
("Acceptance","Independent reviewer, tenant separation, request binding, current policy recheck, one-time consumption and audit event. Check Governance synthetic ticket count increases by exactly one. Preserve release logs and IDs without input text."),
("AISX integration","For future CodeIQ/ContactIQ/ConverseIQ adapters use typed, scoped operations and downstream idempotency plus approval. External side effects require durable outbox or idempotency and reconciliation; current local atomicity does not automatically extend to real tools."),
],["Proposed action","Review","Approved exact action","One ticket"]),
("Use case: government-oriented AI","Governance demonstration without certification",[
("Scenario","A federal contractor wants evidence that an agent separates permissions, review and security testing. Use synthetic project records only; no federal information, PII, CUI or production secrets."),
("Demonstrate","Run allow and deny cases, invoke write approval from separate reviewer, run local regression, review audit HMAC validation, export governance JSON. Identify gaps: OIDC, authorization policy lifecycle, external audit, approved hosting and data controls."),
("Evidence","Record deployment version, fixture version, target scope, test execution date, roles and control mapping against contract requirements by qualified owner. No ATO, FedRAMP, NIST compliance, cyber certification or production effectiveness inferred from the demo."),
("Acceptance","All control demonstrations pass, no bypass or data disclosure, unresolved production gaps documented. Independent security, privacy and legal review must approve real workloads and controls. Do not upload government data."),
],["Synthetic scenario","Security controls","Evidence","Independent review"]),
("Incident investigation","Triage, containment, recovery",[
("Detect","Unusual block bursts, approved requests with unexpected scope, invalid chain or scanner failure. Capture minimal event ID, tenant, policy version, time, code and operator. Do not collect raw prompt text by default."),
("Contain","If exposure or permission bypass suspected, revoke at edge, stop service, isolate data/backup and notify security owner. OPA failure should block eligible actions; do not disable OPA to recover unless explicit reviewed security change."),
("Investigate","Review trusted logs and reports, compare expected roles and policy, check approvals and exact action binding. Reproduce using harmless synthetic inputs in isolated environment. Audit failures require independent checkpoint and key verification; do not overwrite chain."),
("Recover","Patch control, run regression and integration, restore verified backup if authorized, rotate compromised credentials, document owner and signoff. Reopen only after repeatable acceptance. Maintain incident chronology outside app."),
],["Detect","Contain","Investigate","Recover"]),
("Monitoring and operational metrics","Pilot objectives, not SLA",[
("Current measurements","Decision counts grouped across audit kinds; approval pending includes expired. Reports have source, date, cases and failure count. No live alerting, quotas, latency histogram or uptime SLA in app; add edge/collector metrics."),
("Suggested pilot measures","Unauthorized action success target zero; reviewer bypass zero; P95 gateway latency and throughput on representative workload; approval queue age and expiry; audit completeness, alert time, false positive/negative rate for labeled inputs. Define thresholds with risk owner."),
("Known scale limit","Database serializes transactions and verifies tenant chain on writes; at high event count latency grows. Test realistic traffic, capacity and lock contention before scaling. Use append-only audit architecture and verifiable checkpoints for future versions."),
("Feedback loop","Review monthly with security owner, compare baselines, improve control coverage, evaluate regression and stage releases. AISX EvalIQ and AgentOpsIQ integrations proposed; no direct repository integration shipped."),
],["Measure","Compare","Investigate","Improve"]),
("Maintenance and troubleshooting","Recovery checklist and references",[
("Connection and auth","401: verify token, bearer header and startup config. 403: role invalid for route. 404: missing/cross-tenant review. 409: expired/final review. Gateway decision block on HTTP 200 is intended. Never disable authorization."),
("Database and Docker","If DB locked, stop competing processes, verify disk/access. If PostgreSQL unavailable, examine private network/credentials. Audit chain false: key mismatch or tamper; isolate. Verify stable key and backups, never edit audit to recover. Use deployment manual."),
("Security quality","Unexpected allow: stop pilot, investigate identity, exact scope and regression. Unexpected OPA outage: examine private endpoint and policy; fail closed. External evidence import schema rejects malformed IDs, duplicates and oversized cases; normalize reviewed data."),
("References","OPA: https://www.openpolicyagent.org/docs/\nMCP: https://github.com/modelcontextprotocol/python-sdk\nPyRIT: https://github.com/microsoft/PyRIT\nGarak: https://github.com/NVIDIA/garak\nFastAPI: https://fastapi.tiangolo.com/"),
],["Observe","Isolate","Correct safely","Retest"]),
]
def render(name,kind,pages):
    c=canvas.Canvas(str(OUT/name),pagesize=letter);c.setTitle("AISX AgentShield | "+kind);c.setAuthor("AISX LLC | Engineering reference")
    W,H=letter
    def header(page,title,sub):
        c.setFillColor(NAVY);c.rect(0,H-108,W,108,fill=1,stroke=0)
        c.setFillColor(HexColor("#65DFCF"));c.setFont("Helvetica-Bold",12);c.drawString(44,H-29,"AISX  /  AGENTSHIELD")
        c.setFillColor(white);c.setFont("Helvetica-Bold",22);c.drawString(44,H-61,title)
        c.setFont("Helvetica",11);c.setFillColor(HexColor("#CFDFEA"));c.drawString(44,H-84,sub)
        c.setFillColor(MUTED);c.setFont("Helvetica",9);c.drawString(44,27,"AgentShield v1.0.0   |   "+kind+"   |   22 Dec 2026")
        c.drawRightString(W-44,27,f"{page:02d} / {len(pages)+2:02d}")
        c.setStrokeColor(HexColor("#D4E1E8"));c.line(44,43,W-44,43)
    def para(txt,x,y,w,font="Helvetica",size=11,leading=15):
        c.setFont(font,size);c.setFillColor(INK)
        for line in txt.split("\n"):
            for segment in simpleSplit(line,font,size,w):c.drawString(x,y,segment);y-=leading
        return y
    header(1,kind,"Enterprise AI Agent Security & Red Teaming Platform")
    c.setFillColor(TEAL);c.roundRect(44,555,W-88,92,10,fill=1,stroke=0)
    c.setFillColor(white);c.setFont("Helvetica-Bold",25);c.drawString(62,608,"Secure agent decisions")
    c.setFont("Helvetica",12);c.drawString(62,580,"FastAPI  /  MCP  /  OPA  /  Governance  /  Audit")
    y=511
    for h,t in [("Audience","Roman Jazmin / AISX LLC. Security engineers, platform administrators, reviewers, auditors and portfolio reviewers."),("Release scope","Version 1.0.0: production-oriented reference with fixed synthetic tools and controlled local security regression; not certified for production or federal workloads."),("Reading path","Follow the numbered sections, perform the workflows in a synthetic environment and complete documented acceptance gates before expanding scope."),("Companion package","AISX_AgentShield_v1.0.0.zip; separate deployment and operational manuals. Test evidence included in source archive.")]:
        c.setFont("Helvetica-Bold",13);c.setFillColor(TEAL);c.drawString(44,y,h);y=para(t,44,y-22,W-88,size=12,leading=17)-26
    c.showPage()
    header(2,"Contents",kind+" | Sequential workflows and reference")
    y=652
    for i,(title,sub,_,__) in enumerate(pages,3):
        c.setFillColor(TEAL);c.setFont("Helvetica-Bold",11);c.drawString(44,y,f"{i:02}")
        c.setFillColor(INK);c.setFont("Helvetica-Bold",11);c.drawString(78,y,title)
        c.setFont("Helvetica",9);c.setFillColor(MUTED);c.drawString(78,y-13,sub)
        y-=38
    c.showPage()
    for i,(title,sub,sections,flow) in enumerate(pages,3):
        header(i,title,sub)
        top=655; bw=(W-88-3*15)/4; x=44
        for j,label in enumerate(flow):
            c.setFillColor(PALE);c.setStrokeColor(TEAL);c.roundRect(x,top-44,bw,44,7,fill=1,stroke=1)
            lines=simpleSplit(label,"Helvetica-Bold",9,bw-12);c.setFillColor(NAVY);c.setFont("Helvetica-Bold",9);yy=top-21+((len(lines)-1)*5)
            for line in lines:c.drawCentredString(x+bw/2,yy,line);yy-=11
            if j<3:
                a=x+bw+2;c.setStrokeColor(TEAL);c.line(a,top-22,a+10,top-22);c.line(a+6,top-18,a+10,top-22);c.line(a+6,top-26,a+10,top-22)
            x+=bw+15
        y=584
        for h,t in sections:
            c.setFillColor(TEAL);c.setFont("Helvetica-Bold",12);c.drawString(44,y,h)
            y=para(t,44,y-20,W-88)-20
        assert y>52,(kind,title,y)
        if title in {"Architecture and trust","Human authorization"} and y>203:
            # Explicit decision branches, not a sequential interpretation of all outcomes.
            c.setFont("Helvetica-Bold",10);c.setFillColor(TEAL);c.drawString(44,190,"Decision and execution paths")
            cx=W/2
            c.setFillColor(NAVY);c.roundRect(cx-92,145,184,29,5,fill=1,stroke=0)
            c.setFillColor(white);c.setFont("Helvetica-Bold",10);c.drawCentredString(cx,156,"Policy decision")
            c.setStrokeColor(TEAL);c.line(cx,145,cx,134);c.line(126,134,W-126,134)
            for xx,label,caption,bg in [(126,"ALLOW","Execute fixed read", "#dcefe5"),(cx,"REVIEW","Independent approval", "#fff0d8"),(W-126,"BLOCK","No tool execution", "#f9e0e0")]:
                c.line(xx,134,xx,123);c.setFillColor(HexColor(bg));c.roundRect(xx-78,89,156,34,6,fill=1,stroke=0);c.setFillColor(INK);c.setFont("Helvetica-Bold",10);c.drawCentredString(xx,109,label);c.setFont("Helvetica",9);c.drawCentredString(xx,96,caption)
            c.setFont("Helvetica",9);c.setFillColor(MUTED);c.drawCentredString(cx,70,"Reviewed writes require exact resubmission; all outcomes are audited.")
        c.showPage()
    c.save()
render("AISX_AgentShield_Deployment_Manual.pdf","Deployment Manual",D)
render("AISX_AgentShield_Operational_Manual.pdf","Operational Manual",O)
