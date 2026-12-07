import math
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import SecurityEvent, User, UserRole
from app.schemas.schemas import (
    EventBatchIngestRequest,
    EventIngestItem,
    IngestSummaryResponse,
    PaginatedEventsResponse,
    SecurityEventResponse,
)
from app.services.alert_manager import EventProcessingPipeline, serialize_alert_ws_payload
from app.services.normalizer import parse_csv_events
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/events", tags=["Security Events"])
pipeline = EventProcessingPipeline()


@router.get("", response_model=PaginatedEventsResponse)
def list_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    search: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    source_type: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    is_simulated: Optional[bool] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityEvent.message.ilike(term),
                SecurityEvent.source_ip.ilike(term),
                SecurityEvent.username.ilike(term),
                SecurityEvent.event_uid.ilike(term),
                SecurityEvent.table_name.ilike(term),
                SecurityEvent.target_resource.ilike(term),
            )
        )
    if severity:
        query = query.filter(SecurityEvent.severity == severity.lower())
    if category:
        query = query.filter(SecurityEvent.category == category.lower())
    if source_type:
        query = query.filter(SecurityEvent.source_type == source_type.lower())
    if risk_level:
        query = query.filter(SecurityEvent.risk_level == risk_level)
    if is_simulated is not None:
        query = query.filter(SecurityEvent.is_simulated == is_simulated)

    total = query.count()
    total_pages = max(1, math.ceil(total / page_size))
    items = (
        query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return PaginatedEventsResponse(
        items=[SecurityEventResponse.model_validate(e) for e in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event_detail(
    event_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not event:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security event not found.")
    return event


@router.post("/ingest", response_model=IngestSummaryResponse, status_code=status.HTTP_201_CREATED)
async def ingest_event(
    payload: EventIngestItem,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    try:
        res = pipeline.process_single(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    for alert in res.alerts_created:
        await ws_manager.broadcast(serialize_alert_ws_payload(alert))

    return IngestSummaryResponse(
        processed=0 if res.duplicate else 1,
        duplicates_skipped=1 if res.duplicate else 0,
        invalid_records=0,
        alerts_generated=len(res.alerts_created),
        incidents_created=len(res.incidents_created),
    )


@router.post("/ingest-batch", response_model=IngestSummaryResponse, status_code=status.HTTP_201_CREATED)
async def ingest_batch(
    payload: EventBatchIngestRequest,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    processed = 0
    duplicates = 0
    invalid = 0
    alerts_count = 0
    incidents_count = 0
    errors = []

    for idx, item in enumerate(payload.events):
        try:
            res = pipeline.process_single(db, item)
            if res.duplicate:
                duplicates += 1
            else:
                processed += 1
            alerts_count += len(res.alerts_created)
            incidents_count += len(res.incidents_created)
            for alert in res.alerts_created:
                await ws_manager.broadcast(serialize_alert_ws_payload(alert))
        except Exception as exc:
            invalid += 1
            errors.append(f"Item {idx}: {exc}")

    return IngestSummaryResponse(
        processed=processed,
        duplicates_skipped=duplicates,
        invalid_records=invalid,
        alerts_generated=alerts_count,
        incidents_created=incidents_count,
        errors=errors[:25],
    )


@router.post("/upload-csv", response_model=IngestSummaryResponse, status_code=status.HTTP_201_CREATED)
async def upload_csv_logs(
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    filename = (file.filename or "").lower()
    if not filename.endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv files are permitted for log upload.",
        )

    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
        )

    try:
        items, parse_errors = parse_csv_events(raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    processed = 0
    duplicates = 0
    invalid = len(parse_errors)
    alerts_count = 0
    incidents_count = 0

    for item in items:
        try:
            res = pipeline.process_single(db, item)
            if res.duplicate:
                duplicates += 1
            else:
                processed += 1
            alerts_count += len(res.alerts_created)
            incidents_count += len(res.incidents_created)
            for alert in res.alerts_created:
                await ws_manager.broadcast(serialize_alert_ws_payload(alert))
        except Exception as exc:
            invalid += 1
            parse_errors.append(str(exc))

    return IngestSummaryResponse(
        processed=processed,
        duplicates_skipped=duplicates,
        invalid_records=invalid,
        alerts_generated=alerts_count,
        incidents_created=incidents_count,
        errors=parse_errors[:25],
    )
