from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, require_roles
from app.group import GroupingError, run_grouping, set_group_status
from app.llm import LlmNotConfiguredError, LlmProviderError, LlmValidationError
from app.models import FindingGroup, GroupStatus, Project, Role, User
from app.schemas import GroupOut

router = APIRouter(prefix="/api", tags=["finding-groups"])


def _get_project_or_404(db: Session, project_id: str, tenant_id: str) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


def _get_group_or_404(db: Session, group_id: str, tenant_id: str) -> FindingGroup:
    group = db.get(FindingGroup, group_id)
    if group is None or group.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding group not found")
    return group


@router.post(
    "/projects/{project_id}/group", response_model=list[GroupOut],
    status_code=status.HTTP_201_CREATED,
)
def propose_groups(
    project_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
) -> list[FindingGroup]:
    project = _get_project_or_404(db, project_id, actor.tenant_id)
    try:
        return run_grouping(db, project)
    except GroupingError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    except LlmNotConfiguredError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
    except LlmValidationError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    except LlmProviderError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))


@router.get("/projects/{project_id}/finding-groups", response_model=list[GroupOut])
def list_groups(
    project_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    group_status: str | None = None,
) -> list[FindingGroup]:
    _get_project_or_404(db, project_id, actor.tenant_id)
    query = select(FindingGroup).where(
        FindingGroup.project_id == project_id,
        FindingGroup.tenant_id == actor.tenant_id,
    )
    if group_status is not None:
        try:
            enum_value = GroupStatus(group_status)
        except ValueError:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"Unknown status '{group_status}'",
            )
        query = query.where(FindingGroup.status == enum_value)
    return list(db.scalars(query.order_by(FindingGroup.created_at)).all())


@router.post("/finding-groups/{group_id}/confirm", response_model=GroupOut)
def confirm_group(
    group_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst, Role.reviewer)),
    db: Session = Depends(get_db),
) -> FindingGroup:
    group = _get_group_or_404(db, group_id, actor.tenant_id)
    try:
        return set_group_status(db, group, GroupStatus.confirmed)
    except GroupingError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))


@router.post("/finding-groups/{group_id}/reject", response_model=GroupOut)
def reject_group(
    group_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst, Role.reviewer)),
    db: Session = Depends(get_db),
) -> FindingGroup:
    group = _get_group_or_404(db, group_id, actor.tenant_id)
    try:
        return set_group_status(db, group, GroupStatus.rejected)
    except GroupingError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))
