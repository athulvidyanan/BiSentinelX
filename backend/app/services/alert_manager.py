import uuid
from dataclasses import dataclass
from typing import List, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.models import Alert, Incident, IncidentStatus, SecurityEvent
from app.schemas.schemas import EventIngestItem
from app.services.detection_engine import ThreatDetectionEngine, ensure_default_rules
from app.services.integrations import forward_to_splunk_hec, index_event_in_elasticsearch
from app.services.normalizer import normalize_event


@dataclass
class ProcessedEventResult:
    event: Optional[SecurityEvent]
    duplicate: bool
    alerts_created: List[Alert]
    incidents_created: List[Incident]


class EventProcessingPipeline:
    """Normalizes events, persists to DB, evaluates SIEM rules, creates alerts/incidents, and returns WebSocket payloads."""

    def __init__(self) -> None:
        self.engine = ThreatDetectionEngine()

    def process_single(self, db: Session, item: EventIngestItem) -> ProcessedEventResult:
        ensure_default_rules(db)
        norm = normalize_event(item)

        existing = db.query(SecurityEvent).filter(SecurityEvent.event_hash == norm["event_hash"]).first()
        if existing:
            return ProcessedEventResult(
                event=existing,
                duplicate=True,
                alerts_created=[],
                incidents_created=[],
            )

        event = SecurityEvent(**norm)
        db.add(event)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            existing = db.query(SecurityEvent).filter(SecurityEvent.event_hash == norm["event_hash"]).first()
            return ProcessedEventResult(
                event=existing,
                duplicate=True,
                alerts_created=[],
                incidents_created=[],
            )

        evaluation = self.engine.evaluate(db, event)
        event.risk_score = evaluation.risk_score
        event.risk_level = evaluation.risk_level
        event.risk_reasons = evaluation.reasons
        event.matched_rules = [m.rule_code for m in evaluation.matches]

        if evaluation.matches:
            # Escalate event severity to match highest triggered rule if higher
            rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            highest_sev = max(
                [event.severity] + [m.severity for m in evaluation.matches],
                key=lambda s: rank.get(s, 1),
            )
            event.severity = highest_sev

        alerts_created: List[Alert] = []
        incidents_created: List[Incident] = []

        for match in evaluation.matches:
            # Correlate with an open incident for the same rule/source_ip or create a new incident
            open_incident = (
                db.query(Incident)
                .filter(
                    Incident.status != IncidentStatus.RESOLVED.value,
                    Incident.category == event.category,
                    Incident.source_ip == event.source_ip,
                    Incident.is_simulated == event.is_simulated,
                )
                .order_by(Incident.created_at.desc())
                .first()
            )
            if not open_incident:
                open_incident = Incident(
                    incident_uid=f"INC-{uuid.uuid4().hex[:8].upper()}",
                    title=f"{match.rule_name}" + (f" ({event.source_ip})" if event.source_ip else ""),
                    summary=match.reason,
                    severity=match.severity,
                    risk_score=evaluation.risk_score,
                    status=IncidentStatus.NEW.value,
                    category=event.category,
                    source_ip=event.source_ip,
                    affected_user=event.username,
                    target_resource=event.target_resource or event.table_name,
                    primary_event_id=event.id,
                    is_simulated=event.is_simulated,
                )
                db.add(open_incident)
                db.flush()
                incidents_created.append(open_incident)
            else:
                if evaluation.risk_score > open_incident.risk_score:
                    open_incident.risk_score = evaluation.risk_score
                    open_incident.severity = match.severity
                if not open_incident.affected_user and event.username:
                    open_incident.affected_user = event.username

            alert = Alert(
                alert_uid=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                title=match.rule_name,
                description=match.reason,
                rule_code=match.rule_code,
                severity=match.severity,
                risk_score=evaluation.risk_score,
                risk_level=evaluation.risk_level,
                reasons=evaluation.reasons,
                status=IncidentStatus.NEW.value,
                source_ip=event.source_ip,
                username=event.username,
                target_resource=event.target_resource or event.table_name,
                event_id=event.id,
                incident_id=open_incident.id,
                is_simulated=event.is_simulated,
            )
            db.add(alert)
            db.flush()
            alerts_created.append(alert)

        if index_event_in_elasticsearch(event):
            event.indexed_in_es = True
        if alerts_created:
            forward_to_splunk_hec(event)

        db.commit()
        db.refresh(event)
        for a in alerts_created:
            db.refresh(a)
        for inc in incidents_created:
            db.refresh(inc)

        return ProcessedEventResult(
            event=event,
            duplicate=False,
            alerts_created=alerts_created,
            incidents_created=incidents_created,
        )


def serialize_alert_ws_payload(alert: Alert) -> dict:
    return {
        "type": "new_alert",
        "alert": {
            "id": alert.id,
            "alert_uid": alert.alert_uid,
            "title": alert.title,
            "description": alert.description,
            "rule_code": alert.rule_code,
            "severity": alert.severity,
            "risk_score": alert.risk_score,
            "risk_level": alert.risk_level,
            "source_ip": alert.source_ip,
            "username": alert.username,
            "status": alert.status,
            "incident_id": alert.incident_id,
            "is_simulated": alert.is_simulated,
            "created_at": alert.created_at.isoformat(),
        },
    }
