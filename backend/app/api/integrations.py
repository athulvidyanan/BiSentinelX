from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import SecurityEvent, User, UserRole
from app.schemas.schemas import EventIngestItem, IntegrationStatusItem
from app.services.alert_manager import EventProcessingPipeline, serialize_alert_ws_payload
from app.services.integrations import (
    ensure_elasticsearch_index,
    get_integrations_status,
    index_event_in_elasticsearch,
)
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/integrations", tags=["SIEM Integrations"])
pipeline = EventProcessingPipeline()


@router.get("/status", response_model=List[IntegrationStatusItem])
def integration_status(current_user: User = Depends(get_current_user)):
    return get_integrations_status()


@router.post("/elasticsearch/reindex")
def reindex_elasticsearch(
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    if not settings.ELASTICSEARCH_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Elasticsearch integration is currently disabled (ELASTICSEARCH_ENABLED=false).",
        )
    if not ensure_elasticsearch_index():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Elasticsearch cluster is not reachable.",
        )

    events = db.query(SecurityEvent).filter(SecurityEvent.indexed_in_es.is_(False)).limit(500).all()
    indexed = 0
    for ev in events:
        if index_event_in_elasticsearch(ev):
            ev.indexed_in_es = True
            indexed += 1
    db.commit()
    return {"indexed": indexed}


@router.post("/wazuh/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_wazuh_alert(
    payload: Dict[str, Any],
    x_wazuh_signature: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    if not settings.WAZUH_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Wazuh adapter is disabled.",
        )
    if settings.WAZUH_WEBHOOK_SECRET and x_wazuh_signature != settings.WAZUH_WEBHOOK_SECRET:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Wazuh webhook signature.")

    rule = payload.get("rule", {})
    data = payload.get("data", {})
    agent = payload.get("agent", {})
    level = int(rule.get("level", 3))
    sev = "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low"

    item = EventIngestItem(
        timestamp=payload.get("timestamp"),
        source_type="wazuh",
        category="system",
        action="wazuh_rule_match",
        severity=sev,
        source_ip=data.get("srcip") or agent.get("ip"),
        username=data.get("dstuser") or data.get("srcuser"),
        target_resource=agent.get("name"),
        message=rule.get("description") or payload.get("full_log") or "Wazuh alert event",
        raw_payload=payload,
    )
    res = pipeline.process_single(db, item)
    for alert in res.alerts_created:
        await ws_manager.broadcast(serialize_alert_ws_payload(alert))
    return {
        "processed": 0 if res.duplicate else 1,
        "alerts_generated": len(res.alerts_created),
    }
