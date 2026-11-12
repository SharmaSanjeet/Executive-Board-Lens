"""Seeds a demo project with findings, statements and review state.

For local UI verification without an LLM key:
    docker compose run --rm --no-deps api python seed_demo.py
Idempotent: re-running replaces the demo project's data.
"""
from sqlalchemy import delete, select

from app.db import SessionLocal
from app.models import (
    Document,
    DocumentStatus,
    Finding,
    Project,
    ReviewEvent,
    RiskStatement,
    StatementStatus,
    Tenant,
    User,
    VerificationResult,
)
from app.review import submit_review
from app.schemas import ReviewRequest

PROJECT_NAME = "Meridian Retail - Pentest Q3"

STATEMENTS = [
    {
        "key": "finding-sqli",
        "title": "Customer payment data breach via checkout API",
        "status": StatementStatus.approved,
        "likelihood": "high",
        "confidence": "low",
        "financial": {"low": 180_000, "likely": 650_000, "high": 1_400_000,
                      "confidence": "low", "assumptions": ["One incident per year",
                      "Range derived from the Online sales revenue stream"]},
        "what": "An attacker could extract customer payment card data from the "
                "checkout API and disrupt online sales for several days while "
                "the breach is contained.",
        "qualitative": "Customer data exposure and checkout disruption with "
                       "likely regulatory notification duties.",
        "missing": ["Missing business context: processes for the affected asset."],
        "findings": ["SQL Injection in Payment Checkout API"],
    },
    {
        "key": "finding-mfabypass",
        "title": "Privileged account takeover through MFA bypass",
        "status": None,  # left pending for the review queue demo
        "likelihood": "medium",
        "confidence": "medium",
        "financial": None,
        "what": "An attacker with a stolen password could bypass multi-factor "
                "authentication and take over privileged accounts, gaining "
                "administrative access to internal systems.",
        "qualitative": "Loss of administrative control and potential data theft.",
        "missing": ["Missing business context: revenue_streams for the affected asset."],
        "findings": ["MFA Bypass via Remember-Me Token"],
    },
]

FINDINGS = [
    {
        "title": "SQL Injection in Payment Checkout API",
        "asset": "api.payments.meridianretail.com",
        "severity": "Critical",
        "cvss": 9.8,
        "pages": [4],
        "description": "Unauthenticated UNION-based SQL injection in the order_id "
                       "parameter of the checkout API allows extraction of the "
                       "customer database.",
    },
    {
        "title": "MFA Bypass via Remember-Me Token",
        "asset": "idp.meridianretail.com",
        "severity": "High",
        "cvss": 8.1,
        "pages": [7],
        "description": "The remember-me token can be replayed after a password "
                       "change, letting an attacker with a stolen credential "
                       "keep access to the account indefinitely.",
    },
]


def main() -> None:
    with SessionLocal() as db:
        tenant = db.scalar(select(Tenant).limit(1))
        admin = db.scalar(select(User).where(User.tenant_id == tenant.id))
        project = db.scalar(
            select(Project).where(Project.tenant_id == tenant.id, Project.name == PROJECT_NAME)
        )
        if project is None:
            project = Project(tenant_id=tenant.id, name=PROJECT_NAME,
                              description="Q3 external penetration test of the retail platform")
            db.add(project)
            db.flush()
        else:
            db.execute(delete(VerificationResult).where(
                VerificationResult.statement_id.in_(
                    select(RiskStatement.id).where(RiskStatement.project_id == project.id)
                )
            ))
            db.execute(delete(ReviewEvent).where(
                ReviewEvent.statement_id.in_(
                    select(RiskStatement.id).where(RiskStatement.project_id == project.id)
                )
            ))
            db.execute(delete(RiskStatement).where(RiskStatement.project_id == project.id))
            db.execute(delete(Finding).where(Finding.project_id == project.id))
            db.execute(delete(Document).where(Document.project_id == project.id))
            db.flush()

        document = Document(
            tenant_id=tenant.id,
            project_id=project.id,
            filename="pentest_report.pdf",
            mime_type="application/pdf",
            sha256="0" * 64,
            page_count=12,
            status=DocumentStatus.extracted,
            uploaded_by=admin.id,
        )
        db.add(document)
        db.flush()

        findings = {}
        for spec in FINDINGS:
            finding = Finding(
                tenant_id=tenant.id,
                document_id=document.id,
                project_id=project.id,
                source_ref={"document_id": document.id, "filename": "pentest_report.pdf",
                            "pages": spec["pages"], "sections": []},
                title=spec["title"],
                description=spec["description"],
                affected_asset=spec["asset"],
                severity_stated=spec["severity"],
                cvss_score=spec["cvss"],
                exploitability="Remote, unauthenticated, low skill.",
                evidence="Proof of concept demonstrated in the report.",
                remediation="Patch per the report's recommendation.",
            )
            db.add(finding)
            findings[spec["title"]] = finding
        db.flush()

        decision_options = [
            {"option": o, "cost": c, "effort": e, "timeline": t, "residual_risk": r}
            for o, c, e, t, r in [
                ("accept", "None", "low", "Immediate", "Full risk retained."),
                ("mitigate", "Engineering time (2 sprints)", "medium", "30 days",
                 "Reduced but nonzero after patching."),
                ("transfer", "Cyber insurance premium", "low", "60 days",
                 "Financial exposure transferred, operational risk remains."),
                ("avoid", "Retire the affected component", "high", "6 months",
                 "Risk eliminated for this channel."),
            ]
        ]

        approved_statement = None
        for spec in STATEMENTS:
            member_ids = [findings[t].id for t in spec["findings"]]
            statement = RiskStatement(
                tenant_id=tenant.id,
                project_id=project.id,
                statement_key=spec["key"],
                version=1,
                title=spec["title"],
                status=StatementStatus.draft,
                likelihood_level=spec["likelihood"],
                confidence=spec["confidence"],
                content={
                    "title": spec["title"],
                    "what_could_happen": spec["what"],
                    "business_function_affected": "Online checkout and payments",
                    "likelihood": {"level": spec["likelihood"], "rationale":
                                   "Exploitation demonstrated in the source report."},
                    "impact": {"qualitative": spec["qualitative"],
                               "financial_range": spec["financial"],
                               "regulatory_exposure":
                                   "Customer PII involved; breach notification duties apply."},
                    "existing_controls_considered":
                        "The source report does not describe existing controls.",
                    "decision_options": decision_options,
                    "assumptions": ["One incident per year"],
                    "missing_context": spec["missing"],
                    "confidence": spec["confidence"],
                },
                source_finding_ids=member_ids,
                missing_context=spec["missing"],
            )
            db.add(statement)
            db.flush()
            if spec["status"] == StatementStatus.approved:
                approved_statement = statement
            else:
                db.add(VerificationResult(
                    tenant_id=tenant.id,
                    statement_id=statement.id,
                    claim_ref="c1",
                    verdict="supported",
                    explanation="The finding demonstrates the claimed exposure.",
                    finding_refs=member_ids,
                ))
                db.add(VerificationResult(
                    tenant_id=tenant.id,
                    statement_id=statement.id,
                    claim_ref="c2",
                    verdict="insufficient",
                    explanation="Business consequence plausible but not evidenced "
                                "in the report.",
                    finding_refs=[],
                ))
                db.flush()

        if approved_statement is not None:
            db.add(VerificationResult(
                tenant_id=tenant.id,
                statement_id=approved_statement.id,
                claim_ref="c1",
                verdict="supported",
                explanation="The finding demonstrates the claimed exposure.",
                finding_refs=approved_statement.source_finding_ids,
            ))
            db.add(VerificationResult(
                tenant_id=tenant.id,
                statement_id=approved_statement.id,
                claim_ref="c2",
                verdict="supported",
                explanation="Impact reasoning follows from the technical finding.",
                finding_refs=approved_statement.source_finding_ids,
            ))
            db.flush()
            submit_review(db, approved_statement, admin,
                          ReviewRequest(action="approve", comment="Demo approval"))

        db.commit()
        print(f"Seeded project '{PROJECT_NAME}' with {len(FINDINGS)} findings "
              f"and {len(STATEMENTS)} statements.")


if __name__ == "__main__":
    main()
