from fastapi import FastAPI

from app.api import auth, documents, findings, projects, users


def create_app() -> FastAPI:
    app = FastAPI(title="AI Board Lens", version="0.1.0")
    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(projects.router)
    app.include_router(documents.router)
    app.include_router(findings.router)

    @app.get("/api/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok"}

    return app


app = create_app()
