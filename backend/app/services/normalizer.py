import hashlib
import io
import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from app.schemas.schemas import EventIngestItem

IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
USER_REGEX = re.compile(
    r"(?:user(?:name)?|account|actor|for)\s*[:= ]\s*['\"]?([a-zA-Z0-9._@-]{2,64})['\"]?",
    re.IGNORECASE,
)


def normalize_timestamp(raw_ts: Optional[str]) -> datetime:
    if not raw_ts or not str(raw_ts).strip():
        return datetime.now(timezone.utc)
    text = str(raw_ts).strip()
    # Numeric epoch
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    if re.fullmatch(r"\d{13}", text):
        return datetime.fromtimestamp(int(text) / 1000.0, tz=timezone.utc)

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        parsed = pd.to_datetime(text, utc=True, errors="coerce")
        if pd.isna(parsed):
            raise ValueError(f"Unparseable timestamp: {raw_ts}")
        dt = parsed.to_pydatetime()

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_ip(ip_str: Optional[str]) -> Optional[str]:
    if not ip_str:
        return None
    cleaned = str(ip_str).strip()
    if not cleaned or cleaned.lower() in {"nan", "none", "null", "-"}:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def extract_ip(explicit_ip: Optional[str], message: str) -> Optional[str]:
    valid = validate_ip(explicit_ip)
    if valid:
        return valid
    match = IPV4_REGEX.search(message or "")
    if match:
        return validate_ip(match.group(0))
    return None


def extract_username(explicit_user: Optional[str], message: str) -> Optional[str]:
    if explicit_user and str(explicit_user).strip().lower() not in {"", "nan", "none", "null", "-"}:
        return str(explicit_user).strip()[:150]
    match = USER_REGEX.search(message or "")
    if match:
        candidate = match.group(1).strip()
        if candidate.lower() not in {"from", "with", "on", "to", "at", "invalid"}:
            return candidate[:150]
    return None


def infer_category(explicit_cat: Optional[str], source_type: str, message: str, table_name: Optional[str]) -> str:
    if explicit_cat and str(explicit_cat).strip():
        return str(explicit_cat).strip().lower()[:60]
    lower = (message or "").lower()
    if table_name or any(k in lower for k in ("sql", "select ", "insert ", "drop ", "pg_", "database", "export")):
        return "database"
    if any(k in lower for k in ("login", "password", "auth", "ssh", "mfa", "session", "token")):
        return "authentication"
    if any(k in lower for k in ("grant", "sudo", "role", "privilege", "permission", "iam", "admin")):
        return "iam"
    if source_type in {"database", "postgres"}:
        return "database"
    if source_type in {"auth"}:
        return "authentication"
    if any(k in lower for k in ("firewall", "port", "connection", "packet", "tls")):
        return "network"
    return "system"


def infer_action(explicit_action: Optional[str], category: str, outcome: str, message: str) -> str:
    if explicit_action and str(explicit_action).strip():
        return str(explicit_action).strip().lower()[:80]
    lower = (message or "").lower()
    if category == "authentication":
        if outcome == "failure" or "fail" in lower or "invalid" in lower:
            return "login_failed"
        return "login_success"
    if category == "database":
        if "export" in lower or "dump" in lower or "copy " in lower:
            return "db_export"
        if "denied" in lower or "unauthorized" in lower:
            return "db_access_denied"
        return "db_query"
    if category == "iam":
        return "permission_change"
    return "system_event"


def infer_outcome(explicit_outcome: Optional[str], message: str) -> str:
    if explicit_outcome and str(explicit_outcome).strip().lower() in {"success", "failure", "blocked"}:
        return str(explicit_outcome).strip().lower()
    lower = (message or "").lower()
    if any(k in lower for k in ("denied", "blocked", "forbidden", "rejected")):
        return "blocked"
    if any(k in lower for k in ("fail", "invalid", "error", "unauthorized")):
        return "failure"
    if any(k in lower for k in ("success", "succeeded", "accepted", "completed", "granted")):
        return "success"
    return "unknown"


def infer_severity(explicit_sev: Optional[str], outcome: str, message: str) -> str:
    allowed = {"critical", "high", "medium", "low", "info"}
    if explicit_sev and str(explicit_sev).strip().lower() in allowed:
        return str(explicit_sev).strip().lower()
    lower = (message or "").lower()
    if any(k in lower for k in ("critical", "exfiltrat", "drop table", "xp_cmdshell", "root compromise")):
        return "critical"
    if any(k in lower for k in ("unauthorized", "union select", "escalation", "grant all", "brute")):
        return "high"
    if outcome in {"failure", "blocked"}:
        return "medium"
    return "low"


def compute_event_hash(normalized: Dict[str, Any]) -> str:
    key_parts = [
        normalized["timestamp"].isoformat(),
        normalized["source_type"],
        normalized["category"],
        normalized["action"],
        normalized.get("source_ip") or "",
        normalized.get("username") or "",
        normalized.get("target_resource") or "",
        normalized["message"],
        "1" if normalized["is_simulated"] else "0",
    ]
    raw = "|".join(key_parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def normalize_event(item: EventIngestItem) -> Dict[str, Any]:
    msg = (item.message or "").strip()
    if not msg:
        raise ValueError("Event message cannot be empty.")

    ts = normalize_timestamp(item.timestamp)
    source_type = (item.source_type or "api").strip().lower()[:40]
    outcome = infer_outcome(item.outcome, msg)
    category = infer_category(item.category, source_type, msg, item.table_name)
    action = infer_action(item.action, category, outcome, msg)
    severity = infer_severity(item.severity, outcome, msg)
    source_ip = extract_ip(item.source_ip, msg)
    dest_ip = validate_ip(item.destination_ip)
    username = extract_username(item.username, msg)

    normalized: Dict[str, Any] = {
        "event_uid": f"EVT-{uuid.uuid4().hex[:12].upper()}",
        "timestamp": ts,
        "source_type": source_type,
        "category": category,
        "action": action,
        "outcome": outcome,
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": dest_ip,
        "username": username,
        "target_resource": (item.target_resource or "").strip()[:255] or None,
        "database_name": (item.database_name or "").strip()[:120] or None,
        "table_name": (item.table_name or "").strip()[:120] or None,
        "query_text": item.query_text,
        "bytes_transferred": int(item.bytes_transferred or 0),
        "rows_affected": int(item.rows_affected or 0),
        "message": msg[:5000],
        "raw_payload": item.raw_payload,
        "is_simulated": bool(item.is_simulated),
    }
    normalized["event_hash"] = compute_event_hash(normalized)
    return normalized


def parse_csv_events(file_bytes: bytes) -> Tuple[List[EventIngestItem], List[str]]:
    errors: List[str] = []
    try:
        df = pd.read_csv(io.BytesIO(file_bytes))
    except Exception as exc:
        raise ValueError(f"Invalid CSV file: {exc}") from exc

    if df.empty:
        return [], ["CSV file contains no rows."]

    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]
    if "message" not in df.columns:
        raise ValueError("CSV must contain a 'message' column.")

    items: List[EventIngestItem] = []
    for idx, row in df.iterrows():
        row_dict = {k: (None if pd.isna(v) else v) for k, v in row.to_dict().items()}
        msg = row_dict.get("message")
        if not msg or not str(msg).strip():
            errors.append(f"Row {idx + 2}: missing required 'message' value.")
            continue
        try:
            bytes_val = int(float(row_dict.get("bytes_transferred") or 0))
            rows_val = int(float(row_dict.get("rows_affected") or 0))
            if bytes_val < 0 or rows_val < 0:
                raise ValueError("Negative transfer metrics are invalid.")
            items.append(
                EventIngestItem(
                    timestamp=str(row_dict["timestamp"]) if row_dict.get("timestamp") is not None else None,
                    source_type=str(row_dict.get("source_type") or "csv"),
                    category=str(row_dict["category"]) if row_dict.get("category") is not None else None,
                    action=str(row_dict["action"]) if row_dict.get("action") is not None else None,
                    outcome=str(row_dict.get("outcome") or "unknown"),
                    severity=str(row_dict["severity"]) if row_dict.get("severity") is not None else None,
                    source_ip=str(row_dict["source_ip"]) if row_dict.get("source_ip") is not None else None,
                    destination_ip=str(row_dict["destination_ip"]) if row_dict.get("destination_ip") is not None else None,
                    username=str(row_dict["username"]) if row_dict.get("username") is not None else None,
                    target_resource=str(row_dict["target_resource"]) if row_dict.get("target_resource") is not None else None,
                    database_name=str(row_dict["database_name"]) if row_dict.get("database_name") is not None else None,
                    table_name=str(row_dict["table_name"]) if row_dict.get("table_name") is not None else None,
                    query_text=str(row_dict["query_text"]) if row_dict.get("query_text") is not None else None,
                    bytes_transferred=bytes_val,
                    rows_affected=rows_val,
                    message=str(msg),
                    raw_payload=row_dict,
                    is_simulated=str(row_dict.get("is_simulated", "")).lower() in {"true", "1", "yes"},
                )
            )
        except Exception as exc:
            errors.append(f"Row {idx + 2}: {exc}")

    return items, errors
