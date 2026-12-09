import ipaddress
import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.models import DetectionRule, SecurityEvent


DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "rule_code": "BRUTE_FORCE",
        "name": "Brute-Force Login Detection",
        "description": "Detects 5 or more failed login attempts from the same source IP within 5 minutes.",
        "category": "authentication",
        "severity": "high",
        "enabled": True,
        "threshold_value": 5,
        "window_minutes": 5,
        "risk_weight": 82,
        "config_json": {"match_outcomes": ["failure", "blocked"]},
    },
    {
        "rule_code": "SUSPICIOUS_LOGIN",
        "name": "Suspicious Login Pattern Detection",
        "description": "Detects unusual off-hours logins, unfamiliar external IPs, or multiple user accounts accessed from the same IP.",
        "category": "authentication",
        "severity": "high",
        "enabled": True,
        "threshold_value": 3,
        "window_minutes": 15,
        "risk_weight": 76,
        "config_json": {
            "trusted_cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32"],
            "off_hours_utc": [0, 1, 2, 3, 4, 5],
        },
    },
    {
        "rule_code": "UNAUTHORIZED_DB_ACCESS",
        "name": "Unauthorized Database Access Detection",
        "description": "Detects denied database access attempts and unauthorized queries against sensitive tables.",
        "category": "database",
        "severity": "critical",
        "enabled": True,
        "threshold_value": 1,
        "window_minutes": 10,
        "risk_weight": 90,
        "config_json": {
            "sensitive_tables": [
                "users",
                "credentials",
                "payroll",
                "pg_shadow",
                "pg_authid",
                "audit_logs",
                "secrets",
                "financial_records",
                "api_keys",
                "customer_pii",
            ],
            "authorized_db_users": ["app_service", "dba_admin", "etl_worker"],
        },
    },
    {
        "rule_code": "DATA_EXFILTRATION",
        "name": "Data Exfiltration Detection",
        "description": "Monitors unusually large database exports and bulk data transfers exceeding configured thresholds.",
        "category": "database",
        "severity": "critical",
        "enabled": True,
        "threshold_value": 10000,
        "window_minutes": 15,
        "risk_weight": 94,
        "config_json": {
            "bytes_threshold": 52428800,  # 50 MB
            "export_keywords": ["copy ", "pg_dump", "mysqldump", "export", "bulk_download"],
        },
    },
    {
        "rule_code": "PRIVILEGE_ESCALATION",
        "name": "Privilege Escalation Detection",
        "description": "Monitors unexpected role/permission changes, superuser grants, and suspicious administrator elevation.",
        "category": "iam",
        "severity": "critical",
        "enabled": True,
        "threshold_value": 1,
        "window_minutes": 10,
        "risk_weight": 91,
        "config_json": {
            "keywords": [
                "grant all",
                "alter role",
                "superuser",
                "usermod -ag sudo",
                "chmod 777",
                "role escalated",
                "admin_role_granted",
                "privilege escalation",
            ]
        },
    },
    {
        "rule_code": "SQL_INJECTION",
        "name": "SQL Injection Indicator Detection",
        "description": "Identifies SQL injection payloads and signature patterns within application and database logs.",
        "category": "application",
        "severity": "high",
        "enabled": True,
        "threshold_value": 1,
        "window_minutes": 5,
        "risk_weight": 88,
        "config_json": {
            "patterns": [
                r"union\s+all\s+select",
                r"union\s+select",
                r"'\s*or\s+1\s*=\s*1",
                r"'\s*or\s+'1'\s*=\s*'1",
                r";\s*drop\s+table",
                r"xp_cmdshell",
                r"waitfor\s+delay",
                r"benchmark\s*\(",
                r"sleep\s*\(",
                r"information_schema\.tables",
            ]
        },
    },
]


@dataclass
class RuleMatch:
    rule_code: str
    rule_name: str
    severity: str
    score_contribution: int
    reason: str


@dataclass
class DetectionEvaluation:
    risk_score: int
    risk_level: str
    reasons: List[str] = field(default_factory=list)
    matches: List[RuleMatch] = field(default_factory=list)


def score_to_level(score: int) -> str:
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def ensure_default_rules(db: Session) -> None:
    existing = {r.rule_code for r in db.query(DetectionRule.rule_code).all()}
    added = False
    for rule_def in DEFAULT_RULES:
        if rule_def["rule_code"] not in existing:
            db.add(DetectionRule(**rule_def))
            added = True
    if added:
        db.commit()


def _is_trusted_ip(ip_str: str, trusted_cidrs: List[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for cidr in trusted_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


class ThreatDetectionEngine:
    """Evaluates normalized SecurityEvent objects against configurable rules and calculates explainable risk scores."""

    def evaluate(self, db: Session, event: SecurityEvent) -> DetectionEvaluation:
        rules = {r.rule_code: r for r in db.query(DetectionRule).all()}
        if not rules:
            ensure_default_rules(db)
            rules = {r.rule_code: r for r in db.query(DetectionRule).all()}
        matches: List[RuleMatch] = []
        base_reasons: List[str] = []

        combined_text = f"{event.message or ''} {event.query_text or ''} {event.action or ''}".lower()

        # 1. BRUTE_FORCE
        bf_rule = rules.get("BRUTE_FORCE")
        if bf_rule and bf_rule.enabled and event.source_ip:
            is_failed_auth = (
                event.category == "authentication"
                and event.outcome in bf_rule.config_json.get("match_outcomes", ["failure", "blocked"])
            ) or event.action == "login_failed"
            if is_failed_auth:
                window_start = event.timestamp - timedelta(minutes=bf_rule.window_minutes)
                recent_failures = (
                    db.query(SecurityEvent)
                    .filter(
                        SecurityEvent.source_ip == event.source_ip,
                        SecurityEvent.timestamp >= window_start,
                        SecurityEvent.timestamp <= event.timestamp,
                        SecurityEvent.category == "authentication",
                        SecurityEvent.outcome.in_(["failure", "blocked"]),
                    )
                    .count()
                )
                if recent_failures >= bf_rule.threshold_value:
                    matches.append(
                        RuleMatch(
                            rule_code=bf_rule.rule_code,
                            rule_name=bf_rule.name,
                            severity=bf_rule.severity,
                            score_contribution=bf_rule.risk_weight,
                            reason=(
                                f"Detected {recent_failures} failed authentication attempts from IP "
                                f"{event.source_ip} within {bf_rule.window_minutes} minutes "
                                f"(threshold: {bf_rule.threshold_value})."
                            ),
                        )
                    )

        # 2. SUSPICIOUS_LOGIN
        sl_rule = rules.get("SUSPICIOUS_LOGIN")
        if sl_rule and sl_rule.enabled and event.category == "authentication":
            suspicious_reasons: List[str] = []
            trusted_cidrs = sl_rule.config_json.get("trusted_cidrs", [])
            off_hours = set(sl_rule.config_json.get("off_hours_utc", [0, 1, 2, 3, 4, 5]))
            multi_account_hit = False

            if event.source_ip and not _is_trusted_ip(event.source_ip, trusted_cidrs):
                suspicious_reasons.append(f"unfamiliar external source IP {event.source_ip}")

                window_start = event.timestamp - timedelta(minutes=sl_rule.window_minutes)
                distinct_users = {
                    row[0]
                    for row in db.query(SecurityEvent.username)
                    .filter(
                        SecurityEvent.source_ip == event.source_ip,
                        SecurityEvent.category == "authentication",
                        SecurityEvent.timestamp >= window_start,
                        SecurityEvent.timestamp <= event.timestamp,
                        SecurityEvent.username.isnot(None),
                    )
                    .all()
                    if row[0]
                }
                if len(distinct_users) >= sl_rule.threshold_value:
                    multi_account_hit = True
                    suspicious_reasons.append(
                        f"{len(distinct_users)} distinct accounts targeted/accessed from {event.source_ip} "
                        f"in {sl_rule.window_minutes}m"
                    )

            if event.timestamp.hour in off_hours and event.outcome == "success":
                suspicious_reasons.append(f"off-hours login at {event.timestamp.strftime('%H:%M UTC')}")

            if any(k in combined_text for k in ("impossible travel", "tor exit", "anomalous", "unfamiliar location")):
                suspicious_reasons.append("anomalous geolocation or network indicator in telemetry")

            if multi_account_hit or len(suspicious_reasons) >= 2 or (
                event.outcome == "success" and any("unfamiliar external" in r for r in suspicious_reasons)
                and any(k in combined_text for k in ("off-hours", "anomalous", "admin", "root", "suspicious"))
            ):
                matches.append(
                    RuleMatch(
                        rule_code=sl_rule.rule_code,
                        rule_name=sl_rule.name,
                        severity=sl_rule.severity,
                        score_contribution=sl_rule.risk_weight,
                        reason=f"Suspicious authentication behavior: {'; '.join(suspicious_reasons)}.",
                    )
                )

        # 3. UNAUTHORIZED_DB_ACCESS
        db_rule = rules.get("UNAUTHORIZED_DB_ACCESS")
        if db_rule and db_rule.enabled and (event.category == "database" or event.table_name or event.database_name):
            sensitive_tables = [t.lower() for t in db_rule.config_json.get("sensitive_tables", [])]
            authorized_users = {u.lower() for u in db_rule.config_json.get("authorized_db_users", [])}
            table_lower = (event.table_name or "").lower()
            user_lower = (event.username or "").lower()

            hit_sensitive_table = bool(table_lower and table_lower in sensitive_tables) or any(
                t in combined_text for t in sensitive_tables
            )
            access_denied = event.outcome in {"failure", "blocked"} or any(
                k in combined_text for k in ("unauthorized", "permission denied", "access denied", "not authorized")
            )
            unauthorized_actor = bool(hit_sensitive_table and user_lower and user_lower not in authorized_users)

            if access_denied or unauthorized_actor:
                detail = []
                if access_denied:
                    detail.append("denied/unauthorized database operation")
                if hit_sensitive_table:
                    detail.append(f"sensitive table '{event.table_name or 'protected resource'}' targeted")
                if unauthorized_actor:
                    detail.append(f"actor '{event.username}' is outside authorized DB service roles")
                matches.append(
                    RuleMatch(
                        rule_code=db_rule.rule_code,
                        rule_name=db_rule.name,
                        severity=db_rule.severity,
                        score_contribution=db_rule.risk_weight,
                        reason=f"Database access violation: {'; '.join(detail)}.",
                    )
                )

        # 4. DATA_EXFILTRATION
        exfil_rule = rules.get("DATA_EXFILTRATION")
        if exfil_rule and exfil_rule.enabled:
            bytes_threshold = int(exfil_rule.config_json.get("bytes_threshold", 52428800))
            rows_threshold = int(exfil_rule.threshold_value)
            export_keywords = exfil_rule.config_json.get("export_keywords", [])
            has_export_kw = any(kw in combined_text for kw in export_keywords)

            if (
                event.bytes_transferred >= bytes_threshold
                or event.rows_affected >= rows_threshold
                or (has_export_kw and (event.bytes_transferred > 1048576 or event.rows_affected > 1000))
            ):
                mb = round(event.bytes_transferred / (1024 * 1024), 2)
                matches.append(
                    RuleMatch(
                        rule_code=exfil_rule.rule_code,
                        rule_name=exfil_rule.name,
                        severity=exfil_rule.severity,
                        score_contribution=exfil_rule.risk_weight,
                        reason=(
                            f"Potential data exfiltration: transferred {mb} MB "
                            f"({event.rows_affected:,} rows) from {event.target_resource or event.table_name or 'data store'}."
                        ),
                    )
                )

        # 5. PRIVILEGE_ESCALATION
        pe_rule = rules.get("PRIVILEGE_ESCALATION")
        if pe_rule and pe_rule.enabled:
            pe_keywords = pe_rule.config_json.get("keywords", [])
            matched_kws = [kw for kw in pe_keywords if kw in combined_text]
            if matched_kws or event.action in {"grant_role", "sudo_escalation", "privilege_escalation"}:
                matches.append(
                    RuleMatch(
                        rule_code=pe_rule.rule_code,
                        rule_name=pe_rule.name,
                        severity=pe_rule.severity,
                        score_contribution=pe_rule.risk_weight,
                        reason=(
                            f"Privilege escalation indicator detected for actor '{event.username or 'unknown'}' "
                            f"(signals: {', '.join(matched_kws) if matched_kws else event.action})."
                        ),
                    )
                )

        # 6. SQL_INJECTION
        sqli_rule = rules.get("SQL_INJECTION")
        if sqli_rule and sqli_rule.enabled:
            patterns = sqli_rule.config_json.get("patterns", [])
            raw_target = f"{event.query_text or ''} {event.message or ''}"
            matched_patterns = [p for p in patterns if re.search(p, raw_target, re.IGNORECASE)]
            if matched_patterns:
                matches.append(
                    RuleMatch(
                        rule_code=sqli_rule.rule_code,
                        rule_name=sqli_rule.name,
                        severity=sqli_rule.severity,
                        score_contribution=sqli_rule.risk_weight,
                        reason=(
                            f"SQL injection signature matched ({len(matched_patterns)} pattern(s)) "
                            f"in payload from {event.source_ip or 'unknown IP'}."
                        ),
                    )
                )

        # Compute explainable risk score
        if matches:
            top_score = max(m.score_contribution for m in matches)
            multi_rule_bonus = min(10, (len(matches) - 1) * 5)
            risk_score = min(100, top_score + multi_rule_bonus)
            reasons = [m.reason for m in matches]
        else:
            severity_baseline = {
                "critical": 75,
                "high": 55,
                "medium": 32,
                "low": 12,
                "info": 5,
            }
            risk_score = severity_baseline.get(event.severity, 12)
            if event.outcome in {"failure", "blocked"}:
                risk_score = min(39, risk_score + 10)
                base_reasons.append(f"Baseline score elevated due to '{event.outcome}' outcome.")
            else:
                base_reasons.append("Routine activity; no threat detection rules triggered.")
            reasons = base_reasons

        return DetectionEvaluation(
            risk_score=risk_score,
            risk_level=score_to_level(risk_score),
            reasons=reasons,
            matches=matches,
        )
