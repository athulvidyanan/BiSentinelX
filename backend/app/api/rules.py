from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.auth import _record_audit
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import DetectionRule, User, UserRole
from app.schemas.schemas import DetectionRuleResponse, DetectionRuleUpdateRequest
from app.services.detection_engine import ensure_default_rules

router = APIRouter(prefix="/api/rules", tags=["Detection Rules"])


@router.get("", response_model=List[DetectionRuleResponse])
def list_rules(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ensure_default_rules(db)
    return db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()


@router.patch("/{rule_id}", response_model=DetectionRuleResponse)
def update_rule(
    rule_id: int,
    payload: DetectionRuleUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found.")

    if payload.enabled is not None:
        rule.enabled = payload.enabled
    if payload.severity is not None:
        rule.severity = payload.severity
    if payload.threshold_value is not None:
        rule.threshold_value = payload.threshold_value
    if payload.window_minutes is not None:
        rule.window_minutes = payload.window_minutes
    if payload.risk_weight is not None:
        rule.risk_weight = payload.risk_weight
    if payload.config_json is not None:
        rule.config_json = payload.config_json

    db.commit()
    db.refresh(rule)

    _record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="DETECTION_RULE_UPDATED",
        resource_type="detection_rule",
        resource_id=rule.rule_code,
        details={
            "enabled": rule.enabled,
            "threshold_value": rule.threshold_value,
            "window_minutes": rule.window_minutes,
            "severity": rule.severity,
        },
        ip_address=request.client.host if request.client else None,
    )
    return rule
