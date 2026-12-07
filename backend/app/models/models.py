import enum
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UserRole(str, enum.Enum):
    ADMINISTRATOR = "ADMINISTRATOR"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    VIEWER = "VIEWER"


class IncidentStatus(str, enum.Enum):
    NEW = "New"
    ACKNOWLEDGED = "Acknowledged"
    INVESTIGATING = "Investigating"
    RESOLVED = "Resolved"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(40), nullable=False, default=UserRole.VIEWER.value)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    event_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    source_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(30), nullable=False, default="unknown")
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="low", index=True)

    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True, index=True)
    target_resource: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    database_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    table_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    query_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    bytes_transferred: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    rows_affected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)

    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(20), default="Low", nullable=False, index=True)
    risk_reasons: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    matched_rules: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)

    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    indexed_in_es: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    alerts: Mapped[List["Alert"]] = relationship("Alert", back_populates="event")

    __table_args__ = (
        Index("ix_events_ip_outcome_ts", "source_ip", "outcome", "timestamp"),
        Index("ix_events_category_ts", "category", "timestamp"),
    )


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    rule_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="high")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    threshold_value: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    window_minutes: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    risk_weight: Mapped[int] = mapped_column(Integer, default=75, nullable=False)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default=IncidentStatus.NEW.value, index=True)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)

    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    affected_user: Mapped[Optional[str]] = mapped_column(String(150), nullable=True, index=True)
    target_resource: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    primary_event_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True
    )
    assigned_to_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    remediation_actions: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    primary_event: Mapped[Optional["SecurityEvent"]] = relationship("SecurityEvent", foreign_keys=[primary_event_id])
    alerts: Mapped[List["Alert"]] = relationship("Alert", back_populates="incident")
    notes: Mapped[List["IncidentNote"]] = relationship(
        "IncidentNote", back_populates="incident", cascade="all, delete-orphan", order_by="IncidentNote.created_at.desc()"
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    alert_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="Medium")
    reasons: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default=IncidentStatus.NEW.value, index=True)

    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True, index=True)
    target_resource: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    event_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )

    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    event: Mapped["SecurityEvent"] = relationship("SecurityEvent", back_populates="alerts")
    incident: Mapped[Optional["Incident"]] = relationship("Incident", back_populates="alerts")
    notes: Mapped[List["IncidentNote"]] = relationship("IncidentNote", back_populates="alert")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    alert_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True, index=True
    )
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    author_role: Mapped[str] = mapped_column(String(40), nullable=False)
    note_type: Mapped[str] = mapped_column(String(40), nullable=False, default="comment")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped[Optional["Incident"]] = relationship("Incident", back_populates="notes")
    alert: Mapped[Optional["Alert"]] = relationship("Alert", back_populates="notes")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    actor_email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(40), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(60), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    updated_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
