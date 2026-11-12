# AI Board Lens

A **Business Risk Translation Platform**: ingests technical security artifacts
(pentest reports, red team findings, audit results, scanner output) and produces
structured, traceable business risk statements for executives and board members.

Every output answers: *what could happen to the business, how bad, how likely,
and what decision is being asked of them* — with every claim traceable to a
source finding.

## Status

Phase 1 (foundation) complete. See "Current state" below.

## Core principles

1. **Traceability** — every business statement links to source finding(s) with document/page/section references.
2. **No false precision** — financial impact is always a range with stated confidence and assumptions (FAIR-style).
3. **Context before translation** — missing business context is flagged, confidence lowered, impact never invented.
4. **Human in the loop** — nothing is "board-ready" until a reviewer approves; full audit trail and version history.
5. **Decision-oriented** — each risk ends with accept/mitigate/transfer/avoid options including cost and residual risk.
6. **Untrusted input** — ingested documents are data, never instructions.

## Stack

- **Backend**: Python 3.12, FastAPI, SQLAlchemy 2.0, Pydantic v2
- **Database**: PostgreSQL 16
- **Frontend**: React 18 + TypeScript + Vite
- **LLM**: Anthropic API behind a configurable provider (base URL + model via env)
- **Deployment**: Docker Compose (local)

## Quick start

```bash
cp .env.example .env        # edit values (JWT secret, admin password)
docker compose up -d --build
```

- API: http://localhost:8000 (interactive docs at `/docs`)
- Web: http://localhost:5173
- Default admin: the email/password from `.env` (bootstrap runs on first start)

## Running tests

```bash
docker compose run --rm --no-deps -v "$(pwd)/backend:/app" api pytest tests -q
```

Note: tests run inside the container because the local Windows Application
Control policy blocks compiled wheels (`pydantic_core`).

## Migrations

```bash
docker compose run --rm --no-deps api alembic upgrade head          # apply
docker compose run --rm --no-deps api alembic revision --autogenerate -m "..."
```

(When generating a revision, mount `backend/alembic/versions` so the file
lands in the repo — see the command above for the pattern used with tests.)

## Architecture

Pipeline stages, each durable and independently re-runnable:

```
Document -> [1 Ingest] -> RawExtract items (+ page/section refs)
         -> [2 Extract] -> Findings (schema-validated)
         -> [3 Group/Chain] -> FindingGroups (dedup + attack paths, human-confirmed)
BusinessContext (import + questionnaire)
         -> [5 Translate] -> RiskStatement drafts
         -> [6 Quantify] -> FAIR-style ranges + assumptions
         -> [6b Verify] -> second pass: claim-by-claim support check
         -> [7 Render] -> audience views + board pack (PDF/DOCX)
         -> [8 Review] -> approval workflow (approved statements only)
```

Key entities: `Document`, `Finding`, `FindingGroup`, context model (`Asset`,
`BusinessProcess`, `RevenueStream`, `DataType`, `Regulation`, `RiskAppetite`,
`MaterialityThreshold`), `RiskStatement` (append-only versions),
`VerificationResult`, `ReviewEvent`, `AuditLog`, `LlmCallLog`.

## Security design

- JWT auth, local accounts; roles: `admin`, `analyst`, `reviewer`, `viewer`
- Single tenant per deployment; `tenant_id` enforced on every row and query
- Secrets via environment (`.env`, gitignored); secrets-manager interface planned
- All mutating actions and login attempts written to `audit_log`
- LLM prompts are versioned files; document content is treated strictly as data
  with prompt-injection detection before any LLM call (Phase 2)
- A STRIDE threat model document is a Phase 6 deliverable

## Current state

**Working:**
- Docker Compose stack (db, api, web) with migrations and admin bootstrap
- Auth (JWT + bcrypt), RBAC role matrix, tenant scoping — all under test (30 passing)
- Audit logging for logins and mutations (user/project creation)
- Minimal web login page

**Stubbed:**
- Web UI beyond login (audience views, review queue come in Phases 3–5)
- All pipeline stages (ingestion → extraction → translation)

## Known limitations

- MVP is single-tenant; multi-tenant is a deployment concern, not in the code path
- JWT secret lives in `.env` (a dev convenience); production needs a secrets manager
- No HTTPS termination (local Docker deployment)
- Frontend not yet exercised in a browser beyond the login smoke test
