# Executive Board Lens

**Technical security findings, translated into board-ready risk.**

Executive Board Lens is a Business Risk Translation Platform. It ingests the
technical artifacts security teams already produce — pentest reports, red team
findings, audit results, scanner output, Jira backlogs — and turns them into
structured, traceable business risk statements that executives and boards can
actually act on.

Every output answers the four questions a director asks: *what could happen to
the business, how bad, how likely, and what decision is being asked of us* —
with every claim traceable back to a page number in the source report.

When a security incident lands, the clock starts running: SEC Form 8-K
Item 1.05 gives issuers **4 business days** from a materiality determination
to disclose. Executive Board Lens tracks incidents with that countdown, an
immutable determination timestamp, and a disclosure-committee trail —
decision support with a documented record, not legal advice.

![Pipeline walkthrough](screenshots/demo.gif)

---

## The problem it solves

Security teams and boards speak different languages, and the translation
between them is manual, inconsistent, and unverifiable:

- **Raw findings don't inform decisions.** "SQL injection in the payment
  API (CVSS 9.8)" means nothing to a director deciding budget. What they need
  is: customer card data is exposed, checkout could be disrupted for days
  during containment, PCI-DSS notification duties apply, likely annualized
  exposure $180K–$1.4M.
- **Spreadsheets and slide decks lose the evidence.** When a board pack is
  hand-written, nobody can click a risk statement and trace it to the exact
  finding, page and evidence that justify it. When the next audit asks "prove
  it", the chain is gone.
- **Quantification is either missing or invented.** Most translations either
  give no financial sense at all, or produce a single confident number with no
  assumptions. Boards need ranges with stated confidence — or an honest "not
  quantifiable with the context available".
- **Nothing is review-ready.** LLM output alone can't go to a board. Drafts
  need a second verification pass, a human reviewer with explicit sign-off,
  and an audit trail of who approved what, when.
- **Incidents put you on a clock.** When a security incident may be material,
  SEC rules give you four business days from the determination to disclose.
  That timeline is usually managed by memory and email: when exactly was
  materiality determined, who was in the room, and how many days remain
  become reconstruction projects — exactly when the company can least afford
  them.

## The value it adds

| Without Board Lens | With Board Lens |
|---|---|
| Hand-written board packs, hours per report | Pipeline-generated drafts, minutes per report |
| Risk claims with no provenance | Every statement links to findings, pages and sections |
| Single-point estimates or nothing | FAIR-style low/likely/high ranges with assumptions, or an honest null |
| Impact numbers guessed in isolation | Impacts grounded in your own assets, revenue streams, regulations and materiality thresholds |
| "The AI said so" | Claim-by-claim verification pass, human approval gate, full audit log |
| One analyst's memory holds the mapping | Business context captured once, reused for every report |
| Incident disclosure timeline reconstructed from email | 4-business-day countdown started by an immutable, audited determination timestamp |

## How it works

```
Documents (PDF / DOCX / CSV / Burp XML / Qualys CSV / Jira Cloud)
  -> [1 Ingest]    RawExtract items with page/section references
  -> [2 Extract]   Structured findings (schema-validated LLM output)
  -> [3 Group]     Duplicates merged, attack paths chained (human-confirmed)
Business Context (assets, processes, revenue streams, data types,
                  regulations, risk appetite, materiality)
  -> [4 Translate] Business risk statements — likelihood, impact, decision options
  -> [5 Quantify]  FAIR-style financial ranges with stated assumptions
  -> [6 Verify]    Second pass: every claim checked against its findings
  -> [7 Review]    Human approval gate — nothing is board-ready until approved
  -> [8 Render]    Board View dashboard + branded PDF/DOCX board pack
```

Core principles baked into the design:

1. **Traceability** — every business statement links to source finding(s) with document/page/section references.
2. **No false precision** — financial impact is always a range with confidence and assumptions, never a bare number; an honest null beats an invented figure.
3. **Context before translation** — missing business context is flagged, confidence is lowered, impact is never invented.
4. **Human in the loop** — drafts become board-ready only through a review workflow with a full audit trail and append-only version history.
5. **Decision-oriented** — each risk ends with accept / mitigate / transfer / avoid options including cost, effort, timeline and residual risk.
6. **Untrusted input** — ingested documents are data, never instructions; prompt-injection heuristics flag suspicious content before any LLM call.
7. **Immutable legal trail** — the materiality determination timestamp that starts the disclosure clock can be set once and never changed; every incident action is audit-logged.

### Incident intake and the disclosure clock

```
Incident reported (title, description, discovered_at)
  -> IR workspace auto-created ("IR: {title}" project)
       report upload, findings, context matching — the same pipeline
  -> Determination brief generated  [deterministic engine: same inputs
       always produce the same factors — regulatory, financial,
       operational, technical — plus evidence gaps and committee questions]
  -> Disclosure committee convened (roster in Business Context)
  -> Determination memo recorded  [versioned, append-only: the formal
       committee decision with rationale and attendees; a "material"
       decision starts the 4-business-day clock]
  -> 4-business-day countdown (weekends skipped, holidays not modeled)
  -> DUE / OVERDUE state visible to everyone who needs it
```

Positioning: this is **decision support with a documented trail** — it never
tells you whether you are legally material. The brief is assembled by a
deterministic engine (no LLM in the path, so the same inputs always yield the
same factors — that reproducibility is deliberate), and the determination
itself stays a human, committee-level judgment; the platform guarantees the
timeline and the record around that judgment.

## Screenshots

| | |
|---|---|
| **Sign in** — the entry point | **Projects** — assessments and incident IR workspaces side by side |
| ![Login](screenshots/01-login.png) | ![Projects](screenshots/02-projects.png) |
| **Onboarding checklist** — guided pipeline steps, jump-to-action | **Documents** — upload, ingest, Jira import |
| ![Onboarding](screenshots/12-onboarding.png) | ![Documents](screenshots/03-documents.png) |
| **Findings with source references** — severity, asset, CVSS and the exact page in the source report | **Risk statements** — likelihood, impact, financial range, decision options, context gaps |
| ![Findings](screenshots/04-findings.png) | ![Statements](screenshots/05-statements.png) |
| **Review queue** — approval gate with verification verdicts | **Board View** — stats, risk trend, FAIR exposure bar per risk |
| ![Review](screenshots/07-review.png) | ![Board View](screenshots/06-board-view.png) |
| **Incidents** — live disclosure countdowns: due, overdue, no clock yet | **Incident detail** — immutable determination, deadline, IR workspace link |
| ![Incidents](screenshots/09-incidents.png) | ![Incident detail](screenshots/10-incident-detail.png) |
| **Determination brief** — materiality-indicated factors with evidence | **Determination brief** — inconclusive with explicit evidence gaps |
| ![Brief](screenshots/13-determination-brief.png) | ![Brief gaps](screenshots/14-determination-brief-gaps.png) |
| **Determination memo** — versioned committee record, exportable | **Audit Committee dashboard** — clocks, stats, 8-K readiness at a glance |
| ![Memo](screenshots/15-determination-memo.png) | ![Audit dashboard](screenshots/16-audit-committee-dashboard.png) |
| **Disclosure committee** — who convenes when an incident may be material | **Business context** — assets, processes, revenue streams, regulations |
| ![Committee](screenshots/11-disclosure-committee.png) | ![Context](screenshots/08-business-context.png) |

## UI guide (5-minute walkthrough)

1. **Sign in** — single admin account created on first boot (from `.env`).
2. **Business Context** *(top nav)* — describe your business once: assets with
   criticality and owners, business processes, revenue streams with annual
   value ranges, data types, regulations and their disclosure requirements,
   risk appetite and materiality thresholds. Import it in one step from
   JSON or CSV instead of typing (see `samples/business_context.json` for
   the format). Set your **Organization** name — it brands the board pack
   cover page and footers. Add your **Disclosure Committee** roster (legal,
   finance, security, IR leadership) so materiality decisions have a named,
   documented cast.
3. **Incidents** *(top nav)* — when a security incident lands, open it here
   (title, description, discovered-at). Each incident automatically gets an
   **IR workspace** — a project where the IR report and findings run through
   the normal pipeline. Click **"Generate determination brief"** to assemble
   the evidence-linked factors (regulatory duties, asset criticality, finding
   severity, financial exposure vs. your materiality threshold), the evidence
   gaps, and the questions the committee must answer — regenerating stores a
   new version while previous briefs stay on the trail. When the committee
   decides, **"Record committee decision"** writes the formal determination
   memo: decision, rationale, attendees (from your committee roster), and the
   brief snapshot it was based on. A **material** decision starts the
   4-business-day clock; the original clock start is immutable, and
   re-determinations are recorded as new memo versions — the version history
   is the trail. **Download memo (PDF/DOCX)** exports the branded,
   standalone record. The countdown appears on the incident list —
   `DUE IN X BUSINESS DAYS`, `OVERDUE`, or `NO CLOCK YET`.
4. **Audit Committee** *(top nav)* — the oversight screen: every incident
   with its clock (`N business days left`, `Overdue`, `No clock yet`),
   the latest brief recommendation and memo version as chips, and a
   per-incident **8-K readiness** checklist (findings extracted → brief
   generated → memo recorded → clock started → within window). Plus
   summary stats and the committee roster. Read-only by design — the work
   happens in Incidents.

5. **Projects** — open the demo project or create a new one (name +
   description). The onboarding checklist card tracks your pipeline:
   Upload → Extract → Group → Draft → Approve.
6. **Documents tab** — drag-drop a pentest report (PDF/DOCX/CSV) or a
   scanner export (Burp XML, Qualys CSV); scanner files become findings
   directly with no LLM needed. Or connect **Jira Cloud** (site, email, API
   token) and pull issues by JQL — findings arrive with a link back to each
   Jira issue. Click **Ingest**, then **Extract**.
7. **Findings tab** — every extracted finding with severity, asset, CVSS and
   source references. Click a row to open the evidence panel. Search and
   filter by severity and document.
8. **Groups tab** — proposed duplicate merges and attack-path chains to
   confirm or reject.
9. **Risk Statements tab** — each confirmed group or ungrouped finding
   becomes one business risk statement: what could happen, affected business
   function, likelihood with rationale, qualitative impact, financial
   exposure range, regulatory exposure, all four decision options with cost
   and residual risk, and any missing-context flags. **Run verification**
   for a claim-by-claim check. **Edit** to correct wording (saves a new
   append-only version).
10. **Review tab** — the approval gate. Analysts submit; reviewers approve or
   request changes. Approval requires a verification pass, and unsupported
   claims must be explicitly acknowledged. Every decision is audited.
11. **Board View** — the executive dashboard: summary stats, risk trend over
    time, one card per approved risk with its FAIR exposure bar. **Download
    PDF / DOCX** for the branded board pack.

## Local deployment

Requirements: Docker (Docker Desktop works fine) and ~2 GB free.

```bash
cp .env.example .env        # edit: JWT secret, admin email/password
docker compose up -d --build
```

- Web UI: http://localhost:5173
- API: http://localhost:8000 (interactive docs at `/docs`)
- Default admin: the email/password you set in `.env`

Seed the demo project (findings, statements, review state — works with no LLM
key) to explore the UI immediately:

```bash
docker compose run --rm --no-deps api python seed_demo.py
```

Import the demo business context via the **Business Context → Import** card
using `samples/business_context.json`.

### LLM provider

The LLM stages (extraction, grouping, translation, verification) need a
provider configured in `.env` — pick one of three:

**1. Local Ollama (free, offline, no data egress)** — recommended for
evaluation and air-gapped use. A LiteLLM proxy service in `docker-compose.yml`
(model in `litellm-config.yaml`) bridges the app's Anthropic-protocol client
to Ollama on the host, with JSON mode forced so every response is parseable:

```
ABL_ANTHROPIC_API_KEY=<LITELLM_MASTER_KEY from .env>
ABL_ANTHROPIC_BASE_URL=http://litellm:4000
ABL_LLM_MODEL=local-board-lens
```

Verified end-to-end with `ollama/llama3.1:8b` on an 8 GB GPU: translation
produces schema-valid, board-readable statements. A small local model is less
consistent than a frontier model — that's exactly what the review workflow is
for; spot-check drafts before approving.

**2. Anthropic direct** — set `ABL_ANTHROPIC_API_KEY` (default).

**3. OpenRouter** — any frontier model with one account:

```
ABL_ANTHROPIC_API_KEY=sk-or-...
ABL_ANTHROPIC_BASE_URL=https://openrouter.ai/api
ABL_LLM_MODEL=anthropic/claude-sonnet-4.5
```

Without any key, LLM stages return a clear error; upload, ingest, context,
Jira and scanner imports, review and board-pack features all work without it.

### Running tests

296 tests (auth, RBAC, tenant isolation, ingest, extraction, translation,
review workflow, board pack, Jira and scanner integrations, incident
disclosure clock, disclosure committee, materiality determination engine,
versioned determination memos, audit-committee dashboard):

```bash
docker compose run --rm --no-deps -v "$(pwd)/backend:/app" api pytest tests -q
```

### Evaluation harness

Scores extraction accuracy (recall, precision, field accuracy, source-location
accuracy) against expected outputs in `/samples`:

```bash
docker compose run --rm --no-deps \
  -v "$(pwd)/samples:/samples" -v "$(pwd)/backend:/app" \
  -e ABL_ANTHROPIC_API_KEY=$ABL_ANTHROPIC_API_KEY \
  api python -m eval.run_eval --samples-dir /samples
```

Samples are synthetic (regression baseline, not a quality claim); drop
sanitized real reports into `/samples` with matching expected outputs for
credible numbers.

### Migrations

```bash
docker compose run --rm --no-deps api alembic upgrade head
docker compose run --rm --no-deps api alembic revision --autogenerate -m "..."
```

(When generating a revision, mount `backend/alembic/versions` so the file
lands in the repo.)

## Integration guide

### Input integrations

| Source | How | Notes |
|---|---|---|
| **Jira Cloud** | Documents tab → "Import from Jira": save site + email + API token, then run a JQL import | Structured data → findings directly, no LLM. Deterministic identity: re-running the same JQL refreshes the same import instead of duplicating. Each finding links back to its Jira issue. |
| **Burp Suite XML** | Upload the `.xml` export through the Documents drop-zone | Auto-detected at ingest → direct findings with severity, asset, evidence and remediation. |
| **Qualys CSV** | Upload the `.csv` export through the drop-zone | Auto-detected (QID + severity headers) → direct findings. |
| **PDF / DOCX / CSV reports** | Upload through the drop-zone, then Ingest → Extract | Unstructured text: page-level (PDF), section-level (DOCX) or row-level (CSV) locations preserved for traceability. |

### Business context import

One JSON file (entities + links by name) or CSV (rows with a `type` column)
via the Business Context page. Imports are idempotent — re-uploading updates
in place. See `samples/business_context.json` for the schema.

### Production hardening checklist

This codebase is an MVP built for local/single-tenant use. Before exposing it
beyond a trusted network:

- **TLS termination** — put the API behind a reverse proxy (nginx/Traefik/
  Caddy); the app serves plain HTTP by design.
- **Secrets** — move `ABL_JWT_SECRET`, admin password and LLM keys out of
  `.env` into a secrets manager; the JWT secret in `.env` is a dev
  convenience.
- **Integration tokens** — Jira tokens are stored in the database as plain
  JSON (a documented, accepted MVP risk in the threat model). Encrypt at rest
  (application-level envelope encryption or pgcrypto) before hosted
  deployment.
- **Rate limiting & account lockout** — not implemented; handle at the proxy
  or add at the app boundary for internet-facing deployments.
- **Data residency / egress** — for no-egress environments use the Ollama
  provider path; nothing leaves the host.
- **Backups** — the Postgres volume holds all projects and the audit trail;
  include it in your backup schedule (`pg_dump` + the documents volume).
- **Multi-tenancy** — the code enforces `tenant_id` on every row and query,
  but the deployment model is single-tenant; treat multi-tenant hosting as a
  new phase of work, not a config flag.
- **Model choice** — a frontier model produces noticeably more consistent
  drafts than an 8B local model; keep the human review gate either way. LLM
  prompts are versioned files in `backend/prompts/` and every call is logged
  to `llm_call_log` for cost and quality auditing.

## Security & trust design

- JWT auth, local accounts; roles: `admin`, `analyst`, `reviewer`, `viewer`
- Tenant scoping enforced on every row and query
- All logins, mutations and pipeline actions written to `audit_log`
- **Prompt-injection defense**: ingested document content is untrusted data —
  injection heuristics flag suspicious rows, prompts are versioned files, and
  the prompt itself instructs the model to treat document text strictly as data
- **Evidence redaction**: secrets in finding evidence (JWTs, API keys, bearer
  tokens, connection strings, high-entropy blobs) are replaced with
  `[REDACTED]` before storage and before anything is sent to the LLM
- STRIDE threat model with every threat mapped to an implemented mitigation
  (with code references) or an explicitly accepted risk:
  [docs/threat-model.md](docs/threat-model.md)

## Stack

- **Backend**: Python 3.12, FastAPI, SQLAlchemy 2.0, Pydantic v2, fpdf2, python-docx, httpx
- **Database**: PostgreSQL 16, Alembic migrations
- **Frontend**: React 18 + TypeScript + Vite
- **LLM**: Anthropic-compatible API — works with Anthropic direct, OpenRouter, or local Ollama via the bundled LiteLLM proxy
- **Deployment**: Docker Compose

## Known limitations

- Single tenant per deployment (by design, for now)
- Business-day countdown skips weekends but does not model public holidays
  (operators must overlay their own holiday calendar)
- The materiality determination is a human, committee-level judgment — the
  platform tracks the clock and the trail; it does not tell you whether you
  are legally material (and is not legal advice)
- The determination engine matches findings to business-context assets by
  name and parses the financial threshold from its text — a typo in either
  surfaces as an evidence gap rather than a silent wrong answer, but verify
  the parsed values
- Evidence redaction is regex-based (best effort), not format-aware
- Jira Server/Data Center (REST v2 + PAT) and Nessus `.nessus` formats are
  recognized gaps, not started
- LLM translation quality depends on the model; local 8B models need more
  reviewer attention than frontier models

---

## About the architect

**Sanjeet Sharma, CISSP** — security engineer focused on making security
findings legible to the people who fund and govern risk responses.

Connect on LinkedIn:
[linkedin.com/in/sanjeet-sharma-cissp-17b68570](https://www.linkedin.com/in/sanjeet-sharma-cissp-17b68570/)
