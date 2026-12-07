from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import Alert, Incident, IncidentNote, IncidentStatus, SecurityEvent, User, UserRole
from app.schemas.schemas import (
    AlertDetailResponse,
    AlertResponse,
    CommentCreateRequest,
    IncidentNoteResponse,
    SecurityEventResponse,
)

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("", response_model=List[AlertResponse])
def list_alerts(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    rule_code: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if status_filter:
        query = query.filter(Alert.status == status_filter)
    if severity:
        query = query.filter(Alert.severity == severity.lower())
    if rule_code:
        query = query.filter(Alert.rule_code == rule_code)
    return query.order_by(Alert.created_at.desc()).limit(limit).all()


@router.get("/{alert_id}", response_model=AlertDetailResponse)
def get_alert_detail(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    related_q = db.query(SecurityEvent)
    if alert.source_ip:
        related_q = related_q.filter(SecurityEvent.source_ip == alert.source_ip)
    elif alert.username:
        related_q = related_q.filter(SecurityEvent.username == alert.username)
    related_events = related_q.order_by(SecurityEvent.timestamp.desc()).limit(15).all()

    notes = (
        db.query(IncidentNote)
        .filter(IncidentNote.alert_id == alert.id)
        .order_by(IncidentNote.created_at.desc())
        .all()
    )

    detail = AlertDetailResponse.model_validate(alert)
    detail.event = SecurityEventResponse.model_validate(alert.event) if alert.event else None
    detail.related_events = [SecurityEventResponse.model_validate(e) for e in related_events]
    detail.notes = [IncidentNoteResponse.model_validate(n) for n in notes]
    return detail


def _transition_alert(
    db: Session,
    alert_id: int,
    target_status: IncidentStatus,
    actor: User,
) -> Alert:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.status = target_status.value
    if target_status == IncidentStatus.ACKNOWLEDGED and not alert.acknowledged_by:
        alert.acknowledged_by = actor.email
    if target_status == IncidentStatus.RESOLVED:
        alert.resolved_at = datetime.now(timezone.utc)
        if not alert.acknowledged_by:
            alert.acknowledged_by = actor.email

    if alert.incident_id:
        inc = db.query(Incident).filter(Incident.id == alert.incident_id).first()
        if inc and inc.status != IncidentStatus.RESOLVED.value:
            inc.status = target_status.value
            if target_status == IncidentStatus.RESOLVED:
                inc.resolved_at = datetime.now(timezone.utc)

    db.add(
        IncidentNote(
            incident_id=alert.incident_id,
            alert_id=alert.id,
            author_email=actor.email,
            author_role=actor.role,
            note_type="status_change",
            content=f"Alert status changed to {target_status.value}.",
        )
    )
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/{alert_id}/acknowledge", response_model=AlertResponse)
def acknowledge_alert(
    alert_id: int,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    return _transition_alert(db, alert_id, IncidentStatus.ACKNOWLEDGED, current_user)


@router.post("/{alert_id}/investigate", response_model=AlertResponse)
def investigate_alert(
    alert_id: int,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    return _transition_alert(db, alert_id, IncidentStatus.INVESTIGATING, current_user)


@router.post("/{alert_id}/resolve", response_model=AlertResponse)
def resolve_alert(
    alert_id: int,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    return _transition_alert(db, alert_id, IncidentStatus.RESOLVED, current_user)


@router.post("/{alert_id}/comments", response_model=IncidentNoteResponse, status_code=status.HTTP_201_CREATED)
def add_alert_comment(
    alert_id: int,
    payload: CommentCreateRequest,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    note = IncidentNote(
        incident_id=alert.incident_id,
        alert_id=alert.id,
        author_email=current_user.email,
        author_role=current_user.role,
        note_type=payload.note_type,
        content=payload.content.strip(),
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note
