from typing import List

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.auth import _record_audit
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import AuditLog, SystemSetting, User, UserRole
from app.schemas.schemas import AuditLogResponse, SystemSettingUpdate

router = APIRouter(prefix="/api/settings", tags=["System Settings"])


DEFAULT_SETTINGS = [
    ("retention_days", "90", "Number of days to retain normalized security events in PostgreSQL"),
    ("auto_correlate_incidents", "true", "Group related alerts from the same source IP and category into open incidents"),
    ("soc_timezone", "UTC", "Primary display timezone for SOC operations and audit exports"),
    ("websocket_push_enabled", "true", "Broadcast real-time alert notifications over WebSocket"),
]


def ensure_default_settings(db: Session) -> None:
    existing = {s.key for s in db.query(SystemSetting).all()}
    added = False
    for key, val, desc in DEFAULT_SETTINGS:
        if key not in existing:
            db.add(SystemSetting(key=key, value=val, description=desc))
            added = True
    if added:
        db.commit()


@router.get("")
def get_system_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ensure_default_settings(db)
    settings = get_settings()
    rows = db.query(SystemSetting).order_by(SystemSetting.key.asc()).all()
    return {
        "environment": settings.APP_ENV,
        "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE,
        "max_upload_size_mb": settings.MAX_UPLOAD_SIZE_MB,
        "settings": [
            {
                "key": r.key,
                "value": r.value,
                "description": r.description,
                "updated_at": r.updated_at.isoformat(),
                "updated_by": r.updated_by,
            }
            for r in rows
        ],
    }


@router.put("")
def update_system_setting(
    payload: SystemSettingUpdate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    ensure_default_settings(db)
    row = db.query(SystemSetting).filter(SystemSetting.key == payload.key).first()
    if row:
        row.value = payload.value
        row.updated_by = current_user.email
    else:
        row = SystemSetting(
            key=payload.key,
            value=payload.value,
            description="Custom system setting",
            updated_by=current_user.email,
        )
        db.add(row)
    db.commit()
    db.refresh(row)
    _record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="SYSTEM_SETTING_UPDATED",
        resource_type="system_setting",
        resource_id=row.key,
        details={"value": row.value},
        ip_address=request.client.host if request.client else None,
    )
    return {"key": row.key, "value": row.value, "updated_by": row.updated_by}


@router.get("/audit-logs", response_model=List[AuditLogResponse])
def list_audit_logs(
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    return db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(100).all()
