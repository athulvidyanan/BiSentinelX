from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, EmailStr, Field

from app.models.models import IncidentStatus, UserRole


# ---------------- Auth & Users ----------------
class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=6, max_length=128)


class UserResponse(BaseModel):
    id: int
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserResponse


class UserCreateRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = UserRole.VIEWER


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)


# ---------------- Security Events ----------------
class EventIngestItem(BaseModel):
    timestamp: Optional[str] = None
    source_type: str = Field(default="api", max_length=40)
    category: Optional[str] = Field(default=None, max_length=60)
    action: Optional[str] = Field(default=None, max_length=80)
    outcome: Optional[str] = Field(default="unknown", max_length=30)
    severity: Optional[str] = Field(default=None, max_length=20)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=150)
    target_resource: Optional[str] = Field(default=None, max_length=255)
    database_name: Optional[str] = Field(default=None, max_length=120)
    table_name: Optional[str] = Field(default=None, max_length=120)
    query_text: Optional[str] = None
    bytes_transferred: int = Field(default=0, ge=0)
    rows_affected: int = Field(default=0, ge=0)
    message: str = Field(min_length=1, max_length=5000)
    raw_payload: Optional[Dict[str, Any]] = None
    is_simulated: bool = False


class EventBatchIngestRequest(BaseModel):
    events: List[EventIngestItem] = Field(min_length=1, max_length=500)


class SecurityEventResponse(BaseModel):
    id: int
    event_uid: str
    event_hash: str
    timestamp: datetime
    ingested_at: datetime
    source_type: str
    category: str
    action: str
    outcome: str
    severity: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    target_resource: Optional[str] = None
    database_name: Optional[str] = None
    table_name: Optional[str] = None
    query_text: Optional[str] = None
    bytes_transferred: int
    rows_affected: int
    message: str
    risk_score: int
    risk_level: str
    risk_reasons: List[str]
    matched_rules: List[str]
    is_simulated: bool
    indexed_in_es: bool

    model_config = {"from_attributes": True}


class PaginatedEventsResponse(BaseModel):
    items: List[SecurityEventResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class IngestSummaryResponse(BaseModel):
    processed: int
    duplicates_skipped: int
    invalid_records: int
    alerts_generated: int
    incidents_created: int
    errors: List[str] = []


# ---------------- Detection Rules ----------------
class DetectionRuleResponse(BaseModel):
    id: int
    rule_code: str
    name: str
    description: str
    category: str
    severity: str
    enabled: bool
    threshold_value: int
    window_minutes: int
    risk_weight: int
    config_json: Dict[str, Any]
    updated_at: datetime

    model_config = {"from_attributes": True}


class DetectionRuleUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    severity: Optional[str] = Field(default=None, pattern="^(critical|high|medium|low)$")
    threshold_value: Optional[int] = Field(default=None, ge=1, le=1000000000)
    window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    risk_weight: Optional[int] = Field(default=None, ge=1, le=100)
    config_json: Optional[Dict[str, Any]] = None


# ---------------- Alerts & Incidents ----------------
class IncidentNoteResponse(BaseModel):
    id: int
    incident_id: Optional[int] = None
    alert_id: Optional[int] = None
    author_email: str
    author_role: str
    note_type: str
    content: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertResponse(BaseModel):
    id: int
    alert_uid: str
    title: str
    description: str
    rule_code: str
    severity: str
    risk_score: int
    risk_level: str
    reasons: List[str]
    status: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    target_resource: Optional[str] = None
    event_id: int
    incident_id: Optional[int] = None
    acknowledged_by: Optional[str] = None
    is_simulated: bool
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class AlertDetailResponse(AlertResponse):
    event: Optional[SecurityEventResponse] = None
    related_events: List[SecurityEventResponse] = []
    notes: List[IncidentNoteResponse] = []


class CommentCreateRequest(BaseModel):
    content: str = Field(min_length=2, max_length=2000)
    note_type: str = Field(default="comment", pattern="^(comment|investigation|remediation)$")


class IncidentResponse(BaseModel):
    id: int
    incident_uid: str
    title: str
    summary: str
    severity: str
    risk_score: int
    status: str
    category: str
    source_ip: Optional[str] = None
    affected_user: Optional[str] = None
    target_resource: Optional[str] = None
    primary_event_id: Optional[int] = None
    assigned_to_id: Optional[int] = None
    remediation_actions: Optional[str] = None
    is_simulated: bool
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class IncidentDetailResponse(IncidentResponse):
    primary_event: Optional[SecurityEventResponse] = None
    associated_events: List[SecurityEventResponse] = []
    alerts: List[AlertResponse] = []
    notes: List[IncidentNoteResponse] = []


class IncidentStatusUpdateRequest(BaseModel):
    status: IncidentStatus
    remediation_actions: Optional[str] = Field(default=None, max_length=2000)
    note: Optional[str] = Field(default=None, max_length=2000)


# ---------------- Dashboard & Analytics ----------------
class DashboardSummaryResponse(BaseModel):
    total_security_events: int
    total_incidents: int
    active_incidents: int
    critical_alerts: int
    high_risk_activities: int
    failed_login_attempts: int
    suspicious_ip_count: int
    database_access_violations: int
    resolved_incidents: int
    simulated_events: int
    mean_risk_score: float


class AnalyticsSeriesResponse(BaseModel):
    event_timeline: List[Dict[str, Any]]
    severity_distribution: List[Dict[str, Any]]
    category_distribution: List[Dict[str, Any]]
    login_comparison: List[Dict[str, Any]]
    top_suspicious_ips: List[Dict[str, Any]]
    targeted_users: List[Dict[str, Any]]
    incident_resolution_trends: List[Dict[str, Any]]
    database_activity: List[Dict[str, Any]]
    resolution_time_stats: Dict[str, Any]


# ---------------- Integrations & Settings ----------------
class IntegrationStatusItem(BaseModel):
    name: str
    enabled: bool
    status: str  # "Connected" | "Not Connected"
    endpoint: Optional[str] = None
    details: str


class SystemSettingUpdate(BaseModel):
    key: str = Field(min_length=2, max_length=100)
    value: str = Field(max_length=2000)


class AuditLogResponse(BaseModel):
    id: int
    actor_email: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
    ip_address: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}
