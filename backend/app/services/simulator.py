import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.models import Alert, Incident, IncidentNote, SecurityEvent
from app.schemas.schemas import EventIngestItem
from app.services.alert_manager import EventProcessingPipeline


SCENARIO_DEFINITIONS = {
    "brute_force": {
        "name": "Brute-Force Login Attack",
        "description": "Simulates 6 rapid failed authentication attempts from a single external IP within 2 minutes.",
    },
    "suspicious_login": {
        "name": "Suspicious Multi-Account Login",
        "description": "Simulates off-hours access and credential stuffing across 3 user accounts from an unfamiliar external IP.",
    },
    "unauthorized_db_access": {
        "name": "Unauthorized Database Access",
        "description": "Simulates an unauthorized query targeting sensitive payroll and credentials tables.",
    },
    "data_exfiltration": {
        "name": "Bulk Data Exfiltration",
        "description": "Simulates a 142 MB bulk export (85,000 rows) from customer_pii.",
    },
    "privilege_escalation": {
        "name": "Privilege Escalation",
        "description": "Simulates unexpected SUPERUSER role grant and sudo group elevation.",
    },
    "sql_injection": {
        "name": "SQL Injection Probe",
        "description": "Simulates a UNION SELECT SQL injection payload in an API query log.",
    },
}


class SyntheticEventSimulator:
    """Generates controlled, clearly-labeled simulated security events and runs them through the live SIEM pipeline."""

    def __init__(self) -> None:
        self.pipeline = EventProcessingPipeline()

    def _run_items(self, db: Session, items: List[EventIngestItem]) -> Dict[str, Any]:
        processed = 0
        alerts_out = []
        incidents_out = []
        for item in items:
            item.is_simulated = True
            res = self.pipeline.process_single(db, item)
            if not res.duplicate:
                processed += 1
            alerts_out.extend(res.alerts_created)
            incidents_out.extend(res.incidents_created)
        return {
            "events_processed": processed,
            "alerts_generated": len(alerts_out),
            "incidents_created": len(incidents_out),
            "alerts": alerts_out,
        }

    def generate_sample_events(self, db: Session, count: int = 16) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        users = ["a.chen", "m.patel", "s.rodriguez", "k.okafor", "app_service", "dba_admin"]
        internal_ips = ["10.10.1.24", "10.10.2.48", "10.10.4.19", "192.168.10.15"]
        items: List[EventIngestItem] = []

        for i in range(count):
            offset_mins = random.randint(5, 360)
            ts = (now - timedelta(minutes=offset_mins)).isoformat()
            user = random.choice(users)
            src_ip = random.choice(internal_ips)
            kind = i % 4
            nonce = uuid.uuid4().hex[:6]

            if kind == 0:
                items.append(
                    EventIngestItem(
                        timestamp=ts,
                        source_type="simulated",
                        category="authentication",
                        action="login_success",
                        outcome="success",
                        severity="low",
                        source_ip=src_ip,
                        username=user,
                        target_resource="sso-portal",
                        message=f"[SIMULATED] Successful SSO authentication for user {user} ({nonce})",
                        is_simulated=True,
                    )
                )
            elif kind == 1:
                items.append(
                    EventIngestItem(
                        timestamp=ts,
                        source_type="simulated",
                        category="database",
                        action="db_query",
                        outcome="success",
                        severity="low",
                        source_ip=src_ip,
                        username="app_service",
                        database_name="sentinelx_prod",
                        table_name="session_tokens",
                        rows_affected=random.randint(1, 35),
                        bytes_transferred=random.randint(512, 16384),
                        message=f"[SIMULATED] Routine parameterized query on session_tokens ({nonce})",
                        is_simulated=True,
                    )
                )
            elif kind == 2:
                items.append(
                    EventIngestItem(
                        timestamp=ts,
                        source_type="simulated",
                        category="system",
                        action="health_check",
                        outcome="success",
                        severity="info",
                        source_ip=src_ip,
                        username="systemd",
                        target_resource="auth-gateway-01",
                        message=f"[SIMULATED] Periodic TLS certificate and service health check passed ({nonce})",
                        is_simulated=True,
                    )
                )
            else:
                items.append(
                    EventIngestItem(
                        timestamp=ts,
                        source_type="simulated",
                        category="authentication",
                        action="login_failed",
                        outcome="failure",
                        severity="medium",
                        source_ip=src_ip,
                        username=user,
                        target_resource="vpn-gateway",
                        message=f"[SIMULATED] Single mistyped password attempt for {user} ({nonce})",
                        is_simulated=True,
                    )
                )

        return self._run_items(db, items)

    def run_scenario(self, db: Session, scenario: str) -> Dict[str, Any]:
        if scenario not in SCENARIO_DEFINITIONS:
            raise ValueError(f"Unknown scenario '{scenario}'.")

        now = datetime.now(timezone.utc)
        nonce = uuid.uuid4().hex[:6]
        items: List[EventIngestItem] = []

        if scenario == "brute_force":
            attacker_ip = "185.220.101.42"
            for idx in range(6):
                ts = (now - timedelta(seconds=(5 - idx) * 18)).isoformat()
                items.append(
                    EventIngestItem(
                        timestamp=ts,
                        source_type="simulated",
                        category="authentication",
                        action="login_failed",
                        outcome="failure",
                        severity="medium",
                        source_ip=attacker_ip,
                        username="j.miller",
                        target_resource="ssh-bastion-01",
                        message=f"[SIMULATED] Failed SSH password attempt #{idx + 1} for j.miller from {attacker_ip} ({nonce})",
                        is_simulated=True,
                    )
                )

        elif scenario == "suspicious_login":
            ext_ip = "91.214.124.77"
            off_hour_ts = now.replace(hour=2, minute=14, second=0, microsecond=0)
            for idx, uname in enumerate(["a.chen", "m.patel", "k.ross"]):
                ts = (off_hour_ts + timedelta(seconds=idx * 25)).isoformat()
                items.append(
                    EventIngestItem(
                        timestamp=ts,
                        source_type="simulated",
                        category="authentication",
                        action="login_success" if idx == 2 else "login_failed",
                        outcome="success" if idx == 2 else "failure",
                        severity="high",
                        source_ip=ext_ip,
                        username=uname,
                        target_resource="admin-sso-portal",
                        message=f"[SIMULATED] Off-hours login activity from unfamiliar external IP {ext_ip} for {uname} ({nonce})",
                        is_simulated=True,
                    )
                )

        elif scenario == "unauthorized_db_access":
            items.append(
                EventIngestItem(
                    timestamp=now.isoformat(),
                    source_type="simulated",
                    category="database",
                    action="db_access_denied",
                    outcome="blocked",
                    severity="high",
                    source_ip="10.14.22.91",
                    username="dev_intern",
                    database_name="finance_core",
                    table_name="payroll",
                    query_text="SELECT employee_id, ssn, salary_usd FROM payroll;",
                    message=f"[SIMULATED] Unauthorized query attempt on sensitive table payroll by dev_intern ({nonce})",
                    is_simulated=True,
                )
            )

        elif scenario == "data_exfiltration":
            items.append(
                EventIngestItem(
                    timestamp=now.isoformat(),
                    source_type="simulated",
                    category="database",
                    action="db_export",
                    outcome="success",
                    severity="critical",
                    source_ip="172.24.88.14",
                    username="etl_temp_key",
                    database_name="crm_prod",
                    table_name="customer_pii",
                    query_text="COPY (SELECT * FROM customer_pii) TO STDOUT WITH CSV HEADER;",
                    bytes_transferred=148897792,  # ~142 MB
                    rows_affected=85000,
                    target_resource="crm_prod.customer_pii",
                    message=f"[SIMULATED] Bulk database export of 85,000 rows (142 MB) from customer_pii ({nonce})",
                    is_simulated=True,
                )
            )

        elif scenario == "privilege_escalation":
            items.append(
                EventIngestItem(
                    timestamp=now.isoformat(),
                    source_type="simulated",
                    category="iam",
                    action="grant_role",
                    outcome="success",
                    severity="critical",
                    source_ip="10.18.5.77",
                    username="contractor_svc",
                    target_resource="postgresql-iam-role",
                    query_text="ALTER ROLE contractor_svc WITH SUPERUSER; GRANT ALL PRIVILEGES ON DATABASE sentinelx TO contractor_svc;",
                    message=f"[SIMULATED] Unexpected SUPERUSER role escalation and GRANT ALL for contractor_svc ({nonce})",
                    is_simulated=True,
                )
            )

        elif scenario == "sql_injection":
            items.append(
                EventIngestItem(
                    timestamp=now.isoformat(),
                    source_type="simulated",
                    category="application",
                    action="http_api_request",
                    outcome="blocked",
                    severity="high",
                    source_ip="203.0.113.84",
                    username="anonymous",
                    target_resource="/api/v1/customers/search",
                    query_text="SELECT id, email FROM customers WHERE name = 'test' UNION SELECT username, password_hash FROM credentials--'",
                    message=f"[SIMULATED] Suspicious SQL injection UNION SELECT payload detected in request parameters ({nonce})",
                    is_simulated=True,
                )
            )

        result = self._run_items(db, items)
        result["scenario"] = scenario
        return result

    def run_all(self, db: Session) -> Dict[str, Any]:
        sample_res = self.generate_sample_events(db, count=12)
        total_events = sample_res["events_processed"]
        all_alerts = list(sample_res["alerts"])
        total_incidents = sample_res["incidents_created"]

        for key in SCENARIO_DEFINITIONS:
            res = self.run_scenario(db, key)
            total_events += res["events_processed"]
            total_incidents += res["incidents_created"]
            all_alerts.extend(res["alerts"])

        return {
            "events_processed": total_events,
            "alerts_generated": len(all_alerts),
            "incidents_created": total_incidents,
            "alerts": all_alerts,
        }

    def reset_demo_data(self, db: Session, include_all_telemetry: bool = False) -> Dict[str, int]:
        if include_all_telemetry:
            notes_deleted = db.query(IncidentNote).delete()
            alerts_deleted = db.query(Alert).delete()
            incidents_deleted = db.query(Incident).delete()
            events_deleted = db.query(SecurityEvent).delete()
        else:
            sim_inc_ids = [i[0] for i in db.query(Incident.id).filter(Incident.is_simulated.is_(True)).all()]
            sim_alert_ids = [a[0] for a in db.query(Alert.id).filter(Alert.is_simulated.is_(True)).all()]
            notes_deleted = 0
            if sim_inc_ids:
                notes_deleted += db.query(IncidentNote).filter(IncidentNote.incident_id.in_(sim_inc_ids)).delete(synchronize_session=False)
            if sim_alert_ids:
                notes_deleted += db.query(IncidentNote).filter(IncidentNote.alert_id.in_(sim_alert_ids)).delete(synchronize_session=False)
            alerts_deleted = db.query(Alert).filter(Alert.is_simulated.is_(True)).delete(synchronize_session=False)
            incidents_deleted = db.query(Incident).filter(Incident.is_simulated.is_(True)).delete(synchronize_session=False)
            events_deleted = db.query(SecurityEvent).filter(SecurityEvent.is_simulated.is_(True)).delete(synchronize_session=False)

        db.commit()
        return {
            "events_deleted": events_deleted,
            "alerts_deleted": alerts_deleted,
            "incidents_deleted": incidents_deleted,
            "notes_deleted": notes_deleted,
        }
