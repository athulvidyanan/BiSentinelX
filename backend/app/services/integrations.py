import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

from app.core.config import get_settings
from app.models.models import SecurityEvent
from app.schemas.schemas import IntegrationStatusItem


def _es_headers() -> Dict[str, str]:
    settings = get_settings()
    headers = {"Content-Type": "application/json"}
    if settings.ELASTICSEARCH_API_KEY:
        headers["Authorization"] = f"ApiKey {settings.ELASTICSEARCH_API_KEY}"
    return headers


def ensure_elasticsearch_index() -> bool:
    settings = get_settings()
    if not settings.ELASTICSEARCH_ENABLED or not settings.ELASTICSEARCH_URL:
        return False

    base_url = settings.ELASTICSEARCH_URL.rstrip("/")
    index_url = f"{base_url}/{settings.ELASTICSEARCH_INDEX}"
    mapping_path = (
        Path(__file__).resolve().parents[3]
        / "infrastructure"
        / "elasticsearch"
        / "sentinelx-events-mapping.json"
    )
    mapping_body: Dict[str, Any] = {}
    if mapping_path.exists():
        mapping_body = json.loads(mapping_path.read_text(encoding="utf-8"))

    try:
        with httpx.Client(timeout=3.0) as client:
            head = client.head(index_url, headers=_es_headers())
            if head.status_code == 200:
                return True
            if head.status_code == 404:
                put = client.put(index_url, json=mapping_body, headers=_es_headers())
                return put.status_code in (200, 201)
    except Exception:
        return False
    return False


def index_event_in_elasticsearch(event: SecurityEvent) -> bool:
    settings = get_settings()
    if not settings.ELASTICSEARCH_ENABLED or not settings.ELASTICSEARCH_URL:
        return False

    doc = {
        "event_id": event.event_uid,
        "event_hash": event.event_hash,
        "timestamp": event.timestamp.isoformat(),
        "source_type": event.source_type,
        "category": event.category,
        "action": event.action,
        "outcome": event.outcome,
        "severity": event.severity,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "target_resource": event.target_resource,
        "bytes_transferred": event.bytes_transferred,
        "rows_affected": event.rows_affected,
        "risk_score": event.risk_score,
        "risk_level": event.risk_level,
        "is_simulated": event.is_simulated,
        "message": event.message,
        "raw_payload": event.raw_payload,
    }
    url = f"{settings.ELASTICSEARCH_URL.rstrip('/')}/{settings.ELASTICSEARCH_INDEX}/_doc/{event.event_uid}"
    try:
        with httpx.Client(timeout=2.5) as client:
            resp = client.put(url, json=doc, headers=_es_headers())
            if resp.status_code == 404:
                ensure_elasticsearch_index()
                resp = client.put(url, json=doc, headers=_es_headers())
            return resp.status_code in (200, 201)
    except Exception:
        return False


def forward_to_splunk_hec(event: SecurityEvent) -> bool:
    settings = get_settings()
    if not settings.SPLUNK_ENABLED or not settings.SPLUNK_HEC_URL or not settings.SPLUNK_HEC_TOKEN:
        return False
    payload = {
        "time": event.timestamp.timestamp(),
        "source": "sentinelx",
        "sourcetype": f"sentinelx:{event.category}",
        "event": {
            "event_uid": event.event_uid,
            "severity": event.severity,
            "risk_score": event.risk_score,
            "source_ip": event.source_ip,
            "username": event.username,
            "message": event.message,
            "is_simulated": event.is_simulated,
        },
    }
    try:
        with httpx.Client(timeout=2.5, verify=False) as client:
            resp = client.post(
                settings.SPLUNK_HEC_URL,
                json=payload,
                headers={"Authorization": f"Splunk {settings.SPLUNK_HEC_TOKEN}"},
            )
            return resp.status_code == 200
    except Exception:
        return False


def _probe_http(url: Optional[str], headers: Optional[Dict[str, str]] = None) -> tuple[bool, str]:
    if not url:
        return False, "Endpoint URL not configured."
    try:
        with httpx.Client(timeout=2.0, verify=False) as client:
            resp = client.get(url, headers=headers or {})
            if resp.status_code < 500:
                return True, f"HTTP {resp.status_code} reachable"
            return False, f"Unhealthy HTTP {resp.status_code}"
    except Exception as exc:
        return False, f"Connection failed: {type(exc).__name__}"


def get_integrations_status() -> List[IntegrationStatusItem]:
    settings = get_settings()
    items: List[IntegrationStatusItem] = []

    # Elasticsearch
    if settings.ELASTICSEARCH_ENABLED:
        ok, detail = _probe_http(settings.ELASTICSEARCH_URL, _es_headers())
        items.append(
            IntegrationStatusItem(
                name="Elasticsearch",
                enabled=True,
                status="Connected" if ok else "Not Connected",
                endpoint=settings.ELASTICSEARCH_URL,
                details=detail if ok else f"Enabled, but unreachable ({detail}). Core DB storage active.",
            )
        )
    else:
        items.append(
            IntegrationStatusItem(
                name="Elasticsearch",
                enabled=False,
                status="Not Connected",
                endpoint=settings.ELASTICSEARCH_URL or None,
                details="Disabled (ELASTICSEARCH_ENABLED=false). PostgreSQL search active.",
            )
        )

    # Logstash
    ok_ls, detail_ls = _probe_http(settings.LOGSTASH_URL) if settings.LOGSTASH_URL else (False, "Not configured")
    items.append(
        IntegrationStatusItem(
            name="Logstash Pipeline",
            enabled=bool(settings.LOGSTASH_URL and ok_ls),
            status="Connected" if ok_ls else "Not Connected",
            endpoint=settings.LOGSTASH_URL or None,
            details=detail_ls if ok_ls else "Pipeline offline or standby; REST & CSV ingestion active.",
        )
    )

    # Wazuh
    if settings.WAZUH_ENABLED:
        ok_wz, detail_wz = _probe_http(settings.WAZUH_API_URL)
        items.append(
            IntegrationStatusItem(
                name="Wazuh Manager",
                enabled=True,
                status="Connected" if ok_wz else "Not Connected",
                endpoint=settings.WAZUH_API_URL or None,
                details=detail_wz if ok_wz else f"Adapter ready; manager API unreachable ({detail_wz}).",
            )
        )
    else:
        items.append(
            IntegrationStatusItem(
                name="Wazuh Manager",
                enabled=False,
                status="Not Connected",
                endpoint=None,
                details="Optional adapter disabled. Webhook ready at /api/integrations/wazuh/ingest.",
            )
        )

    # Splunk
    if settings.SPLUNK_ENABLED:
        health_url = settings.SPLUNK_HEC_URL.replace("/services/collector/event", "/services/collector/health")
        ok_sp, detail_sp = _probe_http(health_url, {"Authorization": f"Splunk {settings.SPLUNK_HEC_TOKEN}"})
        items.append(
            IntegrationStatusItem(
                name="Splunk HEC",
                enabled=True,
                status="Connected" if ok_sp else "Not Connected",
                endpoint=settings.SPLUNK_HEC_URL or None,
                details=detail_sp,
            )
        )
    else:
        items.append(
            IntegrationStatusItem(
                name="Splunk HEC",
                enabled=False,
                status="Not Connected",
                endpoint=None,
                details="Optional Splunk HTTP Event Collector disabled.",
            )
        )

    return items
