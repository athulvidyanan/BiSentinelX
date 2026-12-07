from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import Alert, Incident, SecurityEvent, User
from app.services.reporter import generate_csv_report, generate_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Audit Reports"])


def _parse_optional_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        text = val.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid ISO datetime: {val}") from exc


@router.get("/preview")
def preview_report(
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    s_dt = _parse_optional_dt(start_date)
    e_dt = _parse_optional_dt(end_date)

    ev_q = db.query(SecurityEvent)
    al_q = db.query(Alert)
    inc_q = db.query(Incident)
    if s_dt:
        ev_q = ev_q.filter(SecurityEvent.timestamp >= s_dt)
        al_q = al_q.filter(Alert.created_at >= s_dt)
        inc_q = inc_q.filter(Incident.created_at >= s_dt)
    if e_dt:
        ev_q = ev_q.filter(SecurityEvent.timestamp <= e_dt)
        al_q = al_q.filter(Alert.created_at <= e_dt)
        inc_q = inc_q.filter(Incident.created_at <= e_dt)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "period": {
            "start": s_dt.isoformat() if s_dt else None,
            "end": e_dt.isoformat() if e_dt else None,
        },
        "total_events": ev_q.count(),
        "total_alerts": al_q.count(),
        "critical_alerts": al_q.filter(Alert.severity == "critical").count(),
        "total_incidents": inc_q.count(),
        "resolved_incidents": inc_q.filter(Incident.status == "Resolved").count(),
    }


@router.get("/export/csv")
def export_csv(
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    s_dt = _parse_optional_dt(start_date)
    e_dt = _parse_optional_dt(end_date)
    content = generate_csv_report(db, s_dt, e_dt)
    filename = f"sentinelx-audit-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.csv"
    return Response(
        content=content,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/export/pdf")
def export_pdf(
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    s_dt = _parse_optional_dt(start_date)
    e_dt = _parse_optional_dt(end_date)
    content = generate_pdf_report(db, s_dt, e_dt)
    filename = f"sentinelx-audit-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.pdf"
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
