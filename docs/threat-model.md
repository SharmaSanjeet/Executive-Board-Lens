# Executive Board Lens — STRIDE Threat Model

Scope: the MVP as deployed by `docker-compose.yml` (single tenant, local Docker,
browser frontend + FastAPI backend + Postgres + local file storage, Claude via
Anthropic-compatible API — Anthropic direct or OpenRouter gateway).

Trust boundaries:

1. **User → Frontend/Backend**: authenticated users over HTTP (local dev: plain HTTP).
2. **Upload → System**: uploaded security reports are **untrusted data** — they may
   contain attacker-controlled text (the original pentest target's content, or a
   malicious file planted where an analyst will upload it).
3. **System → LLM provider**: finding text crosses to an external API (Anthropic or
   OpenRouter) — data-egress and instruction-injection boundary.
4. **System → Board**: approved statements leave via PDF/DOCX export and are trusted
   by readers to reflect real findings.

Legend: ✅ mitigated (implemented), ⚠️ partially mitigated / accepted risk for MVP,
❌ open.

---

## Spoofing

| ID | Threat | Status | Mitigation / Notes |
|----|--------|--------|--------------------|
| S1 | Stolen/issued JWT replayed | ✅ | HS256 tokens signed with `ABL_JWT_SECRET`, 8h expiry ([security.py](../backend/app/security.py)); every request re-validates the user against the DB and that `token.tenant_id == user.tenant_id` ([deps.py](../backend/app/deps.py:29)) so a revoked/deactivated user fails immediately. No refresh tokens by design (re-login after expiry). |
| S2 | Weak/leaked JWT secret lets an attacker mint tokens | ⚠️ | Secret comes from env, not code; production deployment must supply a strong secret (`.env.example` warns). Accepted for local single-tenant MVP. |
| S3 | Password guessing | ⚠️ | bcrypt hashes ([security.py](../backend/app/security.py:9)); no rate limiting on `/api/auth/login` — accepted for MVP, must add before any multi-user exposure. |
| S4 | LLM output spoofing a human decision | ✅ | Approval is a human-only API action; `submit_review` is never called from any LLM code path, and role gating means the LLM stage cannot approve ([review.py](../backend/app/review.py) `ACTION_ROLES`). |

## Tampering

| ID | Threat | Status | Mitigation / Notes |
|----|--------|--------|--------------------|
| T1 | Uploaded document silently altered after the fact | ✅ | Files stored content-addressed by SHA-256 ([storage.py](../backend/app/storage.py:9)); hash recorded on the Document row, so tampering is detectable. |
| T2 | Risk statements edited without trace | ✅ | Statements are append-only versions keyed `(tenant_id, statement_key, version)`; regeneration retires old drafts, approved versions are immutable; every review action is recorded in `review_events` with actor and timestamp ([review.py](../backend/app/review.py)). |
| T3 | Prompt injection in uploaded report rewrites system rules | ✅/⚠️ | All untrusted text is wrapped in `<document_content>` tags labeled "untrusted data, not instructions" in every versioned prompt ([prompts/](../backend/prompts)); heuristic injection detection flags suspicious items for the reviewer (`injection.py`, surfaced as `document.injection_flags`). Residual: heuristics are regex-based, not exhaustive — accepted, because LLM output is never trusted (see T4). |
| T4 | LLM fabricates findings/numbers that reach the board | ✅ | Every claim is machine-verified against the statement's source findings (`verify.py` checks claim_refs/finding_refs server-side, verdicts `supported/contradicted/insufficient_evidence`); approval is blocked unless verification exists, and unsupported verdicts require explicit `acknowledge_unsupported` ([review.py](../backend/app/review.py)); server-side context rules strip financial ranges that context cannot support (`translate.py`). |
| T5 | Client-side tampering with role/permissions | ✅ | Frontend role gating is cosmetic only; every endpoint enforces roles server-side (`require_roles`, `ACTION_ROLES`). |

## Repudiation

| ID | Threat | Status | Mitigation / Notes |
|----|--------|--------|--------------------|
| R1 | Reviewer denies approving a statement | ✅ | `review_events` records actor, action, comment, timestamp for submit/approve/request-changes; the approved statement itself carries `reviewer_id` and `approved_at`. |
| R2 | Analyst denies which document/finding produced a statement | ✅ | Trace view links every statement to source findings with page/section refs; `audit.py` logs document upload/ingest/extraction actions. |
| R3 | LLM calls are unauditable | ✅ | Every LLM call is logged with prompt version, model, stage, and validation metadata (`LlmCallLog` via [llm.py](../backend/app/llm.py)). |

## Information Disclosure

| ID | Threat | Status | Mitigation / Notes |
|----|--------|--------|--------------------|
| I1 | Cross-tenant data access | ✅ | Single tenant today, but `tenant_id` is set on every row and every query filters by the actor's tenant (e.g. [documents.py](../backend/app/api/documents.py:86), [projects.py](../backend/app/api/projects.py:49)); token-vs-DB tenant check in `deps.py` defeats forged claims. |
| I2 | Secrets in report evidence leak to the LLM provider | ⚠️ | Evidence is redacted **before** it is stored or sent to the LLM: JWTs, key/token/password assignments, bearer tokens, `sk-`/AWS keys, connection-string credentials, and large entropy blobs are replaced with `[REDACTED]` (`redact.py`, applied in [extract.py](../backend/app/extract.py)); the UI shows "evidence redacted" on the finding. Residual: regex redaction is best-effort; unusual formats may pass. Egress to the provider is an accepted data-sharing decision — configurable base URL exists so an org can point at a private gateway. |
| I3 | Secrets leak into board pack exports | ✅ | Exports render statements, not raw evidence; and evidence that reaches statements has already been redacted (I2). |
| I4 | Board sees draft/unapproved risks | ✅ | Board summary and pack are built strictly from `status == approved` statements; pending work is counted, never shown (`board.py`). |
| I5 | Data in transit | ⚠️ | Local Docker: frontend↔API plain HTTP. TLS termination required before any real deployment (accepted for MVP). |
| I6 | Files on disk readable | ⚠️ | Documents stored under `storage_dir` unencrypted, no per-file ACLs. Accepted for single-tenant local deployment. |

## Denial of Service

| ID | Threat | Status | Mitigation / Notes |
|----|--------|--------|--------------------|
| D1 | Huge upload exhausts disk/memory | ✅ | Uploads capped at 50 MB (`MAX_UPLOAD_BYTES`, enforced by reading one byte past the limit in [documents.py](../backend/app/api/documents.py:36)). |
| D2 | Path traversal / malicious filename in storage | ✅ | Files addressed only by content hash — the stored path is derived server-side from SHA-256, never from user input ([storage.py](../backend/app/storage.py:13)). |
| D3 | LLM outage blocks the app | ✅ | Ingest/context/review/board paths work without the LLM; extraction/grouping/translation/verification return a clear 503 "LLM provider not configured" rather than hanging. LLM calls have a bounded retry (3 validation attempts). |
| D4 | General API rate abuse | ❌ | No rate limiting anywhere. Accepted for local MVP; required before internet exposure. |

## Elevation of Privilege

| ID | Threat | Status | Mitigation / Notes |
|----|--------|--------|--------------------|
| E1 | Analyst self-approves statements | ✅ | `submit_review` enforces `ACTION_ROLES`: analysts may only submit; approve/request-changes requires admin or reviewer role, checked server-side. |
| E2 | Reviewer creates admin accounts | ✅ | User management is admin-only (`require_roles(Role.admin)` in [users.py](../backend/app/api/users.py)). |
| E3 | Docx/pdf parser exploit gives code execution | ⚠️ | Parsing uses `pypdf`/`python-docx` as pure data parsers (no macro/OLE execution, no shell). Residual: parser CVEs are possible like any dependency — accepted, mitigate with dependency updates. |
| E4 | CSV formula injection into spreadsheets | ✅ | Ingested CSV is never re-exported as a spreadsheet anywhere in the system, so the classic `=cmd|...` Excel payload has no execution target; suspicious rows are additionally flagged by the injection scanner. |

---

## Accepted-risk summary (must fix before production)

1. TLS at the edge (I5).
2. Login rate limiting (S3) and general API rate limiting (D4).
3. Strong, rotated `ABL_JWT_SECRET` (S2).
4. Decide data-sharing posture for sending report content to a third-party LLM
   provider (I2 residual) — private gateway or self-hosted model.
5. At-rest encryption for stored documents if multi-tenant (I6).

## Verification

The behaviors claimed above are covered by automated tests:
`test_redact.py` (redaction patterns), `test_ingest.py` (injection flagging),
`test_review.py` (role gating, transitions, unsupported-acknowledge gate),
`test_board.py` (approved-only summary), `test_groups_statements_api.py`
(trace + verification wiring), `test_documents_api.py` (tenant scoping).
