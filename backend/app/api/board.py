from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.board import build_board_summary
from app.board_pack import render_docx, render_pdf
from app.db import get_db
from app.deps import get_current_user
from app.models import Project, User

router = APIRouter(prefix="/api", tags=["board"])


def _get_project_or_404(db: Session, project_id: str, tenant_id: str) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


@router.get("/projects/{project_id}/board-summary")
def board_summary(
    project_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Board view: approved statements only, ranked; pending work counted."""
    project = _get_project_or_404(db, project_id, actor.tenant_id)
    return build_board_summary(db, project)


@router.get("/projects/{project_id}/board-pack")
def board_pack(
    project_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    file_format: str = "pdf",
) -> Response:
    if file_format not in ("pdf", "docx"):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "format must be 'pdf' or 'docx'",
        )
    project = _get_project_or_404(db, project_id, actor.tenant_id)
    summary = build_board_summary(db, project)
    if not summary["board_ready"]:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "No approved risk statements for this project; a board pack "
            "cannot be produced until a reviewer approves at least one "
            "statement",
        )

    safe_name = project.name.replace(" ", "-").replace("/", "-")
    if file_format == "pdf":
        content = render_pdf(summary)
        media_type = "application/pdf"
    else:
        content = render_docx(summary)
        media_type = (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="board-pack-{safe_name}.{file_format}"'
        },
    )
