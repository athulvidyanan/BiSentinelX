from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import Alert, Incident, IncidentNote, IncidentStatus, SecurityEvent, User, UserRole
from app.schemas.schemas import (
    AlertResponse,
    CommentCreateRequest,
    IncidentDetailResponse,
    IncidentNoteResponse,
    IncidentResponse,
    IncidentStatusUpdateRequest,
    SecurityEventResponse,
)

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.get("", response_model=List[IncidentResponse])
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if severity:
        query = query.filter(Incident.severity == severity.lower())
    if category:
        query = query.filter(Incident.category == category.lower())
    return query.order_by(Incident.created_at.desc()).all()


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_detail(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    assoc_filters = []
    if incident.source_ip:
        assoc_filters.append(SecurityEvent.source_ip == incident.source_ip)
    if incident.affected_user:
        assoc_filters.append(SecurityEvent.username == incident.affected_user)

    assoc_events: List[SecurityEvent] = []
    if assoc_filters:
        assoc_events = (
            db.query(SecurityEvent)
            .filter(or_(*assoc_filters))
            .order_by(SecurityEvent.timestamp.desc())
            .limit(20)
            .all()
        )

    detail = IncidentDetailResponse.model_validate(incident)
    detail.primary_event = (
        SecurityEventResponse.model_validate(incident.primary_event) if incident.primary_event else None
    )
    detail.associated_events = [SecurityEventResponse.model_validate(e) for e in assoc_events]
    detail.alerts = [AlertResponse.model_validate(a) for a in incident.alerts]
    detail.notes = [IncidentNoteResponse.model_validate(n) for n in incident.notes]
    return detail


@router.patch("/{incident_id}/status", response_model=IncidentResponse)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdateRequest,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    previous_status = incident.status
    incident.status = payload.status.value
    if payload.remediation_actions is not None:
        incident.remediation_actions = payload.remediation_actions.strip()
    if payload.status == IncidentStatus.RESOLVED:
        incident.resolved_at = datetime.now(timezone.utc)
    elif previous_status == IncidentStatus.RESOLVED.value:
        incident.resolved_at = None

    # Sync open alerts linked to this incident
    for alert in db.query(Alert).filter(Alert.incident_id == incident.id).all():
        alert.status = payload.status.value
        if payload.status == IncidentStatus.RESOLVED:
            alert.resolved_at = datetime.now(timezone.utc)

    note_body = payload.note.strip() if payload.note else f"Status updated from {previous_status} to {incident.status}."
    db.add(
        IncidentNote(
            incident_id=incident.id,
            author_email=current_user.email,
            author_role=current_user.role,
            note_type="remediation" if payload.remediation_actions else "status_change",
            content=note_body,
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


@router.post("/{incident_id}/notes", response_model=IncidentNoteResponse, status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: int,
    payload: CommentCreateRequest,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    note = IncidentNote(
        incident_id=incident.id,
        author_email=current_user.email,
        author_role=current_user.role,
        note_type=payload.note_type,
        content=payload.content.strip(),
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note
