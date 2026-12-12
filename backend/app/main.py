from fastapi import FastAPI

from app.api import (
    audit,
    auth,
    board,
    context,
    documents,
    findings,
    groups,
    incidents,
    integrations,
    projects,
    statements,
    users,
)


def create_app() -> FastAPI:
    app = FastAPI(title="Executive Board Lens", version="0.1.0")
    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(projects.router)
    app.include_router(documents.router)
    app.include_router(findings.router)
    app.include_router(context.context_router)
    app.include_router(groups.router)
    app.include_router(statements.router)
    app.include_router(board.router)
    app.include_router(integrations.router)
    app.include_router(incidents.router)
    app.include_router(audit.router)

    @app.get("/api/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok"}

    return app


app = create_app()
